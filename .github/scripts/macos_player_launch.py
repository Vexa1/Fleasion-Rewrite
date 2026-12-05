"""Launch the shipping Roblox Player on a macOS runner and capture what it says.

Each variant runs its own Player process. The controls are ``baseline`` (no proxy
at all) and ``cold`` (every intercepted host TLS-terminated from the first byte);
``warmup`` variants tunnel the intercepted hosts for the first seconds so the
Player can boot, and variants with ``arm_hosts`` then terminate one host while the
Player is still running.  ``cold+settings`` and ``cold+ca`` seed a trust anchor.

For each variant the script records the Player's exit status or signal, how long
it lived, Roblox's own ``~/Library/Logs/Roblox`` file and any
``DiagnosticReports`` entry, then prints the interesting lines.  Everything is
copied under ``PLAYER_OUTPUT`` so the workflow can upload it as an artifact.

The script never patches certificate verification logic; it only changes which
connections the proxy terminates and what the settings document says.
"""

from __future__ import annotations

import asyncio
import gzip
import hashlib
import json
import os
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import zipfile
import zlib
from dataclasses import dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, cast

from fleasion.proxy.addons.custom_fflags import CustomFFlagModifier
from fleasion.proxy.cache_server import AssetCacheServer
from fleasion.proxy.server import INTERCEPT_HOSTS, FleasionProxy
from fleasion.utils.certs import generate_ca, generate_host_cert, generate_multi_host_cert

if TYPE_CHECKING:
    from collections.abc import Callable, Iterable, Mapping

EMBEDDED_CA_FLAG = 'DFFlagHttpUseEmbeddedCaCerts'
VERSION_HOST = 'clientsettingscdn.roblox.com'
VERSION_PATH = '/v2/client-version/MacPlayer'
PLAYER_SETUP_BASE = 'https://setup.rbxcdn.com/mac/'
LAUNCH_SECONDS = 30.0
LOG_ROOT = Path.home() / 'Library/Logs/Roblox'
CRASH_ROOT = Path.home() / 'Library/Logs/DiagnosticReports'
INTERESTING = (
    'TlsVerificationFail',
    'HttpError',
    'certificate',
    'Certificate',
    'TLS',
    'proxy',
    'RbxTransportTls',
    'trusted CA',
    'certs path',
    'FlagCache',
    'Signature',
    'signature',
)
# Hosts a variant may arm, so each one has a leaf whose SAN actually names it; an
# armed host without its own certificate is served the shared default leaf
CDN_MIRROR_HOSTS = (
    'sc0.rbxcdn.com',
    'sc0ak.rbxcdn.com',
    'sc0aws.rbxcdn.com',
    'sc0gcp.rbxcdn.com',
    'sc1.rbxcdn.com',
)
CERT_HOSTS = tuple(sorted(set(INTERCEPT_HOSTS) | set(CDN_MIRROR_HOSTS)))
# the settings-load trail, printed in full because the whole question is whether
# this build reads file-delivered settings at all
SETTINGS_TOKENS = (
    'ClientSettings',
    'ClientAppSettings',
    'LoadClientSettings',
    'GetClientSettings',
    'EngineFolder',
    'IxpSettings',
    'FlagCache',
    'flag_cache',
)
# The plaintext cache prototype fetches one public asset through the tunnel and
# serves it back with no TLS anywhere in the path (ROUTING5 section 17).  Asset
# delivery itself refused anonymous requests (409), while the thumbnail route
# answers and hands back a CDN URL, so the same two-step the Player uses is used
CACHE_ASSET_IDS = ('1818', '1234')
CACHE_ASSET_TYPE = 1
CACHE_MISS_ID = '999999999999'
# A chain the anchor store accepted can still be refused by a pin or by
# Certificate Transparency; these strings say whether either layer exists at all
CT_TOKENS = (
    'CT_POLICY_EVAL_CTX',
    'SSL_set_ct_validation_callback',
    'SCT_LIST_validate',
    'SignedCertificateTimestamp',
    'Expect-CT',
    'expect_ct',
    'ct_log',
    'SCT_validate',
    'ct_verify',
)
PINNING_TOKENS = (
    'SSL_CTX_set_custom_verify',
    'SSL_CTX_set_verify',
    'X509_VERIFY_PARAM_set1_host',
    'SSL_set1_host',
    'X509_VERIFY_PARAM_set1_policies',
    'SSL_CTX_dane',
    'X509_verify_cert',
    'SSL_get_verify_result',
    'PublicKeyPins',
    'public_key_pins',
    'pinned_public_key',
    'SPKI',
)
TRUST_STORE_TOKENS = (
    'HttpTrustStore',
    'TrustStore',
    'verifyServerCertificate',
    'CertificateVerifier',
    'RbxTransportTls',
    'Loading trusted CA certificate from',
    'Certs in trust store:',
    'ExternalTlsVerificationFail',
    'acceptableCertPolicies',
    'Certificate Transparency required',
    'rbxTransportCertHashCount',
    'DebugRbxTransportCertOverride',
)


def record(line: str) -> None:
    """Print one report line, flushed so CI shows it immediately."""
    print(line, flush=True)


def run(command: Iterable[str], *, timeout: float = 90.0) -> str:
    """Return trimmed command output, or a marker instead of raising."""
    try:
        completed = subprocess.run(
            list(command),
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return f'<{type(exc).__name__}: {exc}>'
    return (completed.stdout or completed.stderr).strip()


def sudo(command: list[str], *, timeout: float = 60.0) -> str:
    """Run a privileged command for the proxy settings."""
    return run(['sudo', '-n', *command], timeout=timeout)


def network_services() -> list[str]:
    """Return every enabled network service.

    The first service in the list is not necessarily the one carrying traffic, so
    the proxy is applied to all of them and the effective state is read back with
    ``scutil --proxy``.
    """
    listing = run(['networksetup', '-listallnetworkservices'])
    services: list[str] = []
    for line in listing.splitlines():
        name = line.strip()
        if not name or name.startswith(('An asterisk', '*')):
            continue
        services.append(name)
    return services


def network_service() -> str | None:
    """Return the first enabled network service name."""
    services = network_services()
    return services[0] if services else None


def set_system_proxy(service: str | None, port: int | None) -> str:
    """Point every network service at our proxy, or turn the proxies off."""
    messages: list[str] = []
    for name in network_services() or ([service] if service else []):
        if port is None:
            messages.extend(
                item
                for item in (
                    sudo(['networksetup', '-setwebproxystate', name, 'off']),
                    sudo(['networksetup', '-setsecurewebproxystate', name, 'off']),
                )
                if item
            )
            continue
        messages.extend(
            item
            for item in (
                sudo(['networksetup', '-setwebproxy', name, '127.0.0.1', str(port)]),
                sudo(['networksetup', '-setsecurewebproxy', name, '127.0.0.1', str(port)]),
                sudo(['networksetup', '-setwebproxystate', name, 'on']),
                sudo(['networksetup', '-setsecurewebproxystate', name, 'on']),
            )
            if item
        )
    effective = run(['scutil', '--proxy'])
    relevant = ' '.join(
        line.strip()
        for line in effective.splitlines()
        if any(key in line for key in ('HTTPSEnable', 'HTTPSProxy', 'HTTPSPort', 'HTTPEnable'))
    )
    return ' | '.join(messages) + f' | effective: {relevant or effective[:200]}'


def fetch_player(output: Path) -> Path | None:
    """Download and extract the shipping Player, returning its executable."""
    ctx = ssl.create_default_context()
    conn = __import__('http.client', fromlist=['HTTPSConnection']).HTTPSConnection(
        VERSION_HOST, 443, timeout=30, context=ctx
    )
    conn.request('GET', VERSION_PATH, headers={'Accept-Encoding': 'identity'})
    version = json.loads(conn.getresponse().read())
    upload = version['clientVersionUpload']
    record(f'live MacPlayer upload: {upload} ({version.get("version")})')
    archive = output / 'RobloxPlayer.zip'
    if not archive.exists():
        urllib.request.urlretrieve(  # ruff: ignore[suspicious-url-open-usage]
            f'{PLAYER_SETUP_BASE}{upload}-RobloxPlayer.zip', archive
        )
    staging = output / 'player'
    if not staging.exists():
        # zipfile extraction drops symlinks and the execute bit, and ditto is the
        # supported way to unpack a signed macOS bundle
        if sys.platform == 'darwin':
            record(f'ditto: {run(["ditto", "-x", "-k", str(archive), str(staging)], timeout=300)}')
        else:
            with zipfile.ZipFile(archive) as bundle:
                bundle.extractall(staging)
    binary = next(
        (path for path in staging.rglob('Contents/MacOS/RobloxPlayer') if path.is_file()), None
    )
    if binary is None:
        return None
    bundle_root = binary.parents[2]
    recorded = run(['xattr', '-dr', 'com.apple.quarantine', str(bundle_root)])
    record(f'quarantine removal: {recorded or "nothing to remove"}')
    for path in bundle_root.rglob('*'):
        if path.is_file():
            try:
                path.chmod(path.stat().st_mode | 0o111)
            except OSError:
                continue
    record(f'codesign verify: {run(["codesign", "--verify", "--deep", "--strict", str(bundle_root)])}')
    record(f'mode: {oct(binary.stat().st_mode & 0o777)}')
    if not os.access(binary, os.X_OK):
        record('FAIL: the Player is still not executable')
        return None
    return binary


def snapshot(directory: Path) -> dict[Path, float]:
    """Return modification times of the files currently in a directory."""
    if not directory.exists():
        return {}
    return {path: path.stat().st_mtime for path in directory.glob('*') if path.is_file()}


def collect_new(directory: Path, before: dict[Path, float], destination: Path, tag: str) -> list[Path]:
    """Copy files created since the snapshot and return the copies."""
    destination.mkdir(parents=True, exist_ok=True)
    copied: list[Path] = []
    for path, mtime in snapshot(directory).items():
        if before.get(path) == mtime:
            continue
        target = destination / f'{tag}-{path.name}'
        try:
            shutil.copy2(path, target)
        except OSError:
            continue
        copied.append(target)
    return copied


def launch(
    binary: Path,
    *,
    seconds: float,
    env_proxy: int | None,
    extra_env: Mapping[str, str] | None = None,
) -> dict[str, object]:
    """Run the Player for a bounded time and report how it ended."""
    environment = os.environ.copy()
    environment.pop('FLEASION_MACOS_LAUNCH_WARMUP_SECONDS', None)
    if extra_env:
        environment.update(extra_env)
    if env_proxy is not None:
        proxy_url = f'http://127.0.0.1:{env_proxy}'
        environment['HTTPS_PROXY'] = proxy_url
        environment['HTTP_PROXY'] = proxy_url
        environment['https_proxy'] = proxy_url
        environment['http_proxy'] = proxy_url
    started = time.monotonic()
    try:
        process = subprocess.Popen(
            [str(binary)],
            stdout=subprocess.PIPE,
            stderr=subprocess.STDOUT,
            env=environment,
            start_new_session=True,
        )
    except OSError as exc:
        return {'error': f'{type(exc).__name__}: {exc}', 'duration': 0.0}
    samples: list[str] = []
    for checkpoint in (3.0, 8.0, 15.0, seconds - 1):
        remaining = checkpoint - (time.monotonic() - started)
        if remaining > 0:
            try:
                process.wait(timeout=remaining)
                break
            except subprocess.TimeoutExpired:
                pass
        if process.poll() is not None:
            break
        # what the Player itself has open: a proxy that never gets a connection
        # and a Player with no sockets at all are different failures
        sockets = run(['lsof', '-nP', '-a', '-p', str(process.pid), '-i'], timeout=20)
        flat = ' ; '.join(sockets.splitlines()) if sockets else 'none'
        samples.append(f't={checkpoint:.0f}s sockets: {flat}')
    expired = False
    try:
        process.wait(timeout=max(1.0, seconds - (time.monotonic() - started)))
    except subprocess.TimeoutExpired:
        expired = True
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(process.pid, signal.SIGKILL)
            except ProcessLookupError:
                pass
            process.wait(timeout=5)
    duration = time.monotonic() - started
    output = (process.stdout.read() if process.stdout else b'').decode(errors='replace')
    returncode = process.returncode
    fallback: str | None = None
    if duration < 1.0 and returncode not in {None, 0}:
        # A bundle started without LaunchServices sometimes aborts immediately;
        # retry once through open so the report says which path worked
        fallback = run(['open', '-n', '-W', str(binary.parents[2])], timeout=seconds + 10)
        duration = round(time.monotonic() - started, 2)
    return {
        'samples': samples,
        'environment': dict(extra_env or {}),
        'open_fallback': fallback,
        'expired': expired,
        'returncode': returncode,
        'signal': -returncode if returncode is not None and returncode < 0 else None,
        'duration': round(duration, 2),
        'output': output[-4000:],
    }


def install_proxy_probe(records: list[dict[str, object]]) -> None:
    """Record the bytes each accepted connection actually delivers.

    The listener binds the handler by class, so the wrapper has to be installed on
    ``FleasionProxy`` itself; instances created afterwards all report here.
    """
    original = FleasionProxy._handle_client  # ruff: ignore[private-member-access]

    class Tee:
        def __init__(self, reader: Any, sink: Any) -> None:
            self._reader = reader
            self._sink = sink

        async def readline(self) -> bytes:
            data = await self._reader.readline()
            self._sink(data)
            return data

        async def read(self, n: int = -1) -> bytes:
            # The tunnel relay reads in blocks rather than lines, so this is where a
            # tunnelled request actually shows up
            data = await self._reader.read(n)
            self._sink(data)
            return data

        async def readexactly(self, n: int) -> bytes:
            data = await self._reader.readexactly(n)
            self._sink(data)
            return data

        async def readuntil(self, separator: bytes = b'\n') -> bytes:
            data = await self._reader.readuntil(separator)
            self._sink(data)
            return data

        def __getattr__(self, name: str) -> Any:
            return getattr(self._reader, name)

    async def counting(self: Any, reader: Any, writer: Any) -> None:
        entry: dict[str, object] = {'bytes': 0, 'first': ''}
        records.append(entry)
        peer = writer.get_extra_info('peername')
        entry['peer'] = f'{peer[0]}:{peer[1]}' if peer else '?'

        entry['down'] = 0
        # The CONNECT exchange is counted before the TLS upgrade; what arrives
        # afterwards is application data, which is what a request would be
        entry['connect_bytes'] = 0
        entry['app_bytes'] = 0
        entry['app_first'] = ''

        def sink(data: bytes) -> None:
            entry['bytes'] = int(entry['bytes']) + len(data)  # type: ignore[arg-type]
            text = str(entry['first'])
            if len(text) < 300:
                entry['first'] = text + data.decode('utf-8', 'replace')
            if entry.get('upgraded'):
                entry['app_bytes'] = int(entry['app_bytes']) + len(data)  # type: ignore[arg-type]
                preview = str(entry['app_first'])
                if len(preview) < 120:
                    entry['app_first'] = preview + data.decode('utf-8', 'replace')

        entry['wid'] = id(writer)
        entry['mono'] = time.monotonic()
        TLS_OUTCOMES.append(entry)
        TLS_BY_WRITER[id(writer)] = entry
        WRITER_OBJECTS[id(writer)] = writer
        try:
            await original(self, Tee(reader, sink), writer)
        finally:
            entry['closed'] = True

    FleasionProxy._handle_client = counting  # ruff: ignore[private-member-access]
    install_tls_outcome_probe()


def install_tls_outcome_probe() -> None:
    """Record how the interception handshake and the first request ended.

    A connection that never sends a request looks identical to one whose TLS
    handshake completed from the outside, so both steps are reported per writer.
    """
    original_start_tls = asyncio.StreamWriter.start_tls
    original_write = asyncio.StreamWriter.write
    original_session = FleasionProxy._run_http_session_safely  # ruff: ignore[private-member-access]
    original_intercepted = FleasionProxy._handle_intercepted_explicit_proxy_client  # ruff: ignore[private-member-access]

    async def upgraded(self: asyncio.StreamWriter, *args: Any, **kwargs: Any) -> Any:
        entry = TLS_BY_WRITER.get(id(self))
        if entry is not None:
            entry['connect_bytes'] = entry.get('bytes', 0)
            entry['upgraded'] = True
        try:
            result = await original_start_tls(self, *args, **kwargs)
        except BaseException as exc:
            if entry is not None:
                entry['tls'] = f'{type(exc).__name__}: {exc}'
            raise
        if entry is not None:
            entry['tls'] = 'ok'
            # A completed TLS 1.2 handshake means the client accepted the chain; the
            # version and cipher say which handshake actually happened
            ssl_object = self.get_extra_info('ssl_object')
            version = ssl_object.version() if ssl_object is not None else None
            cipher = ssl_object.cipher() if ssl_object is not None else None
            entry['tls_version'] = version
            entry['tls_cipher'] = cipher[0] if cipher else None
        return result

    async def session(self: Any, first: Any, reader: Any, writer: Any, host: str, **kwargs: Any) -> Any:
        entry = TLS_BY_WRITER.get(id(writer))
        if entry is not None:
            entry['host'] = host
            entry['request'] = str(getattr(first, 'first_line', b'')[:200])
            entry['request_count'] = int(entry.get('request_count', 0)) + 1  # type: ignore[arg-type]
        return await original_session(self, first, reader, writer, host, **kwargs)

    def write(self: asyncio.StreamWriter, data: Any) -> None:
        # In a tunnel this is the only visible direction: what the proxy returns to
        # the Player, so a request that was answered shows bytes here and nowhere else
        entry = TLS_BY_WRITER.get(id(self))
        if entry is not None:
            entry['down'] = int(entry.get('down', 0)) + len(data)  # type: ignore[arg-type]
        original_write(self, data)

    async def intercepted(self: Any, reader: Any, writer: Any, host: str, log_buffer: Any) -> Any:
        entry = TLS_BY_WRITER.get(id(writer))
        if entry is not None:
            # Marked before the upgrade so a connection that dies in it is still known
            entry['host'] = host
            entry['mode'] = 'intercepted'
        return await original_intercepted(self, reader, writer, host, log_buffer)

    asyncio.StreamWriter.start_tls = upgraded  # type: ignore[method-assign]
    asyncio.StreamWriter.write = write  # type: ignore[method-assign]
    FleasionProxy._run_http_session_safely = session  # ruff: ignore[private-member-access]
    FleasionProxy._handle_intercepted_explicit_proxy_client = intercepted  # ruff: ignore[private-member-access]


def trust_ca(ca: Path) -> str:
    """Install our CA in the system keychain, which the Player reads when the flag is off."""
    return run(
        [
            'sudo',
            'security',
            'add-trusted-cert',
            '-d',
            '-r',
            'trustRoot',
            '-k',
            '/Library/Keychains/System.keychain',
            str(ca),
        ],
        timeout=120,
    )


def seed_local_settings(binary: Path, *, enabled: bool) -> str:
    """Write the trust-store flag where the Player reads it at startup.

    The response-carried flag cannot help the fetch that carries it, so the startup
    files are the only way to select the system store before any request exists.
    """
    bundle = binary.parents[2]
    home = Path.home()
    targets = [
        bundle / 'Contents/Resources/ClientSettings/ClientAppSettings.json',
        bundle / 'Contents/MacOS/ClientSettings/ClientAppSettings.json',
        home / 'Library/Application Support/Roblox/ClientSettings/ClientAppSettings.json',
        home / 'Library/Roblox/ClientSettings/ClientAppSettings.json',
    ]
    written: list[str] = []
    for target in targets:
        try:
            if not enabled:
                target.unlink(missing_ok=True)
                continue
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(
                json.dumps({EMBEDDED_CA_FLAG: False}) + '\n', encoding='utf-8'
            )
        except OSError as exc:
            written.append(f'{target.name}: {exc}')
            continue
        written.append(f'{target.name}: {"written" if enabled else "removed"}')
    return ', '.join(written)


def add_ca_to_bundle(binary: Path, ca: Path) -> str:
    """Append our CA to the CA list the Player ships in its own bundle.

    This is a trust anchor, not a change to verification logic: the Player's
    resource is the same kind of file Fleasion installs into on a real machine.
    """
    store = binary.parents[2] / 'Contents/Resources/ssl/cacert.pem'
    if not store.exists():
        return f'no CA store at {store}'
    backup = store.with_suffix('.pem.fleasion-original')
    if not backup.exists():
        backup.write_bytes(store.read_bytes())
    text = store.read_text(encoding='utf-8', errors='replace')
    before = text.count('BEGIN CERTIFICATE')
    anchor = ca.read_text(encoding='utf-8', errors='replace')
    if anchor.strip() not in text:
        store.write_text(text.rstrip() + '\n' + anchor.rstrip() + '\n', encoding='utf-8')
    after = store.read_text(encoding='utf-8', errors='replace').count('BEGIN CERTIFICATE')
    return f'{store.name}: {before} -> {after} certificates'


def restore_bundle_ca(binary: Path) -> None:
    """Put the shipped CA list back exactly as it was."""
    store = binary.parents[2] / 'Contents/Resources/ssl/cacert.pem'
    backup = store.with_suffix('.pem.fleasion-original')
    if backup.exists():
        store.write_bytes(backup.read_bytes())
        backup.unlink()


def empty_bundle_ca(binary: Path) -> str:
    """Replace the shipped CA list with an empty one, keeping a backup.

    Nothing about the proxy changes: every host stays tunnelled, so the Player sees
    Roblox's real certificates.  If the fetches keep working, the Player is not
    reading this file at all and validates against the compiled copy the flag
    selects.  If they stop, this file is the store that decides, and appending our
    CA to it in the ``cold+ca`` variant should have been enough.
    """
    store = binary.parents[2] / 'Contents/Resources/ssl/cacert.pem'
    if not store.exists():
        return f'no CA store at {store}'
    backup = store.with_suffix('.pem.fleasion-empty')
    if not backup.exists():
        backup.write_bytes(store.read_bytes())
    before = store.read_text(encoding='utf-8', errors='replace').count('BEGIN CERTIFICATE')
    store.write_text('# emptied by the tunnel-only store probe\n', encoding='utf-8')
    after = store.read_text(encoding='utf-8', errors='replace').count('BEGIN CERTIFICATE')
    return f'{store.name}: {before} -> {after} certificates'


def restore_empty_bundle_ca(binary: Path) -> None:
    """Undo ``empty_bundle_ca`` exactly."""
    store = binary.parents[2] / 'Contents/Resources/ssl/cacert.pem'
    backup = store.with_suffix('.pem.fleasion-empty')
    if backup.exists():
        store.write_bytes(backup.read_bytes())
        backup.unlink()


def add_ca_to_resource_store(binary: Path, ca: Path) -> str:
    """Write our CA to the literal path the Player's own lookup names.

    The binary carries ``Resources`` and ``cacert.pem`` next to
    ``[FLog::Error] Failed to get certs path: %s``, which is the file store
    behind ``HttpUseEmbeddedCaCerts``.  The shipped bundle keeps the real list
    under ``Resources/ssl/cacert.pem``, so both spellings are covered.
    """
    resources = binary.parents[2] / 'Contents/Resources'
    target = resources / 'cacert.pem'
    anchor = ca.read_text(encoding='utf-8', errors='replace').strip()
    if target.exists():
        backup = target.with_suffix('.pem.fleasion-original')
        if not backup.exists():
            backup.write_bytes(target.read_bytes())
        before = target.read_text(encoding='utf-8', errors='replace')
    else:
        before = ''
    written = before if anchor in before else before.rstrip() + '\n' + anchor + '\n'
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(written, encoding='utf-8')
    count = written.count('BEGIN CERTIFICATE')
    return f'{target.name}: {count} certificate(s), ours present: {anchor in written}'


def restore_resource_ca(binary: Path) -> None:
    """Put ``Resources/cacert.pem`` back, removing it if we created it."""
    target = binary.parents[2] / 'Contents/Resources/cacert.pem'
    backup = target.with_suffix('.pem.fleasion-original')
    if backup.exists():
        target.write_bytes(backup.read_bytes())
        backup.unlink()
    else:
        target.unlink(missing_ok=True)


COMPILED_CERT_FILE = '/_work/openssl/openssl/tmp/macos/x86_64/ssl/cert.pem'
COMPILED_CERT_DIR = '/_work/openssl/openssl/tmp/macos/x86_64/ssl/certs'


def _openssl_subject_hash(ca_pem: str) -> str:
    """Return the directory hash OpenSSL stores this subject under.

    Parameters
    ----------
    ca_pem : str
        PEM text of the certificate authority.

    Returns
    -------
    str
        Eight lowercase hexadecimal digits.
    """
    from cryptography import x509  # ruff: ignore[import-outside-top-level]

    certificate = x509.load_pem_x509_certificate(ca_pem.encode())
    # OpenSSL names cert-directory entries by SHA1 of the subject
    digest = hashlib.sha1(  # ruff: ignore[hashlib-insecure-hash-function]
        certificate.subject.public_bytes()
    ).digest()[:4]
    return f'{int.from_bytes(digest, "little"):08x}'


def _write_ca_file(target: Path, ca_pem: str) -> str:
    """Write the CA, appending a block when the target is Roblox's own bundle.

    Parameters
    ----------
    target : Path
        Candidate trust-store file.
    ca_pem : str
        PEM text of the certificate authority.

    Returns
    -------
    str
        What happened to this path, for the run log.
    """
    try:
        text = _bundle_text(target, ca_pem)
        if text is None:
            return f'{target} (already present)'
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(text, encoding='utf-8')
    except OSError as exc:
        return f'{target} FAILED: {exc}'
    return f'{target} ({len(text)} B)'


def _bundle_text(target: Path, ca_pem: str) -> str | None:
    """Return the text to write, or nothing when Roblox's bundle already has it.

    Parameters
    ----------
    target : Path
        Candidate trust-store file.
    ca_pem : str
        PEM text of the certificate authority.

    Returns
    -------
    str | None
        Combined bundle text, or ``None`` when the CA block is already there.
    """
    if not (target.name == 'cacert.pem' and target.exists()):
        return ca_pem
    existing = target.read_text(encoding='utf-8', errors='replace')
    if ca_pem in existing:
        return None
    return existing + '\n' + ca_pem


def seed_trust_store_paths(binary: Path, ca: Path) -> str:
    """Write our CA to every trust-store path this build could resolve.

    The binary names ``Resources``/``ssl``/``cacert.pem`` for its own lookup and
    carries OpenSSL's build-time default store paths, so one launch can settle
    which of them the HTTP stack reads by seeding all of them at once.

    Parameters
    ----------
    binary : Path
        Path to the shipped ``RobloxPlayer`` executable.
    ca : Path
        PEM file of the probe certificate authority.

    Returns
    -------
    str
        One ``path (state)`` entry per candidate, joined by semicolons.
    """
    ca_pem = ca.read_text(encoding='utf-8')
    resources = binary.parents[2] / 'Contents/Resources'
    hash_name = _openssl_subject_hash(ca_pem)
    targets: list[Path] = [
        resources / 'ssl/cacert.pem',
        resources / 'cacert.pem',
        resources / 'ssl/certs/cert.pem',
        resources / f'ssl/certs/{hash_name}.0',
        Path.home() / COMPILED_CERT_FILE.lstrip('/'),
        Path.home() / COMPILED_CERT_DIR.lstrip('/') / f'{hash_name}.0',
        Path(COMPILED_CERT_FILE),
        Path(COMPILED_CERT_DIR) / f'{hash_name}.0',
    ]
    return '; '.join(_write_ca_file(target, ca_pem) for target in targets)


def restore_trust_store_paths(binary: Path) -> None:
    """Undo the trust-store writes this probe created.

    Parameters
    ----------
    binary : Path
        Path to the shipped ``RobloxPlayer`` executable.
    """
    restore_bundle_ca(binary)
    resources = binary.parents[2] / 'Contents/Resources'
    for target in (
        resources / 'cacert.pem',
        resources / 'ssl/certs/cert.pem',
    ):
        target.unlink(missing_ok=True)
    for directory in (
        resources / 'ssl/certs',
        Path.home() / COMPILED_CERT_DIR.lstrip('/'),
        Path(COMPILED_CERT_DIR),
    ):
        shutil.rmtree(directory, ignore_errors=True)
    for the_file in (
        Path.home() / COMPILED_CERT_FILE.lstrip('/'),
        Path(COMPILED_CERT_FILE),
    ):
        the_file.unlink(missing_ok=True)


def curl_trust_environment(binary: Path, ca: Path, directory: Path) -> dict[str, str]:
    """Point every OpenSSL and curl trust variable at our CA plus the public roots.

    Parameters
    ----------
    binary : Path
        Path to the shipped ``RobloxPlayer`` executable.
    ca : Path
        PEM file of the probe certificate authority.
    directory : Path
        Working directory for the merged bundle and hashed cert directory.

    Returns
    -------
    dict[str, str]
        Environment overrides for the launch.
    """
    directory.mkdir(parents=True, exist_ok=True)
    bundle = binary.parents[2] / 'Contents/Resources/ssl/cacert.pem'
    upstream = bundle.read_text(encoding='utf-8', errors='replace') if bundle.exists() else ''
    ca_pem = ca.read_text(encoding='utf-8')
    merged = directory / 'ca-bundle.pem'
    merged.write_text(upstream + '\n' + ca_pem, encoding='utf-8')
    hashed = directory / 'certs'
    hashed.mkdir(parents=True, exist_ok=True)
    hash_name = _openssl_subject_hash(ca_pem)
    (hashed / f'{hash_name}.0').write_text(ca_pem, encoding='utf-8')
    (hashed / 'cert.pem').write_text(ca_pem, encoding='utf-8')
    return {
        'SSL_CERT_FILE': str(merged),
        'SSL_CERT_DIR': str(hashed),
        'CURL_CA_BUNDLE': str(merged),
        'CURL_CA_PATH': str(hashed),
    }


def openssl_trust_environment(ca: Path, directory: Path) -> dict[str, str]:
    """Return OpenSSL's documented default-store overrides, pointed at our CA.

    ``SSL_CERT_FILE`` and ``SSL_CERT_DIR`` are the only trust-store switches a
    stock OpenSSL client reads from its environment, which is the one channel
    this binary exposes without any certificate-verification patch.
    """
    directory.mkdir(parents=True, exist_ok=True)
    return {'SSL_CERT_FILE': str(ca), 'SSL_CERT_DIR': str(directory)}


@dataclass
class FlagCacheFile:
    """One Player flag cache, split into the fields its writer logs about."""

    path: Path
    order: str
    signature_size: int
    signature: bytes
    compression: int
    raw: bytes
    document: dict[str, object]
    codec: str = 'raw'
    payload_offset: int = 0


def _decoders() -> list[tuple[str, Callable[[bytes], bytes]]]:
    """Return every decompressor this interpreter has, cheapest first."""
    decoders: list[tuple[str, Callable[[bytes], bytes]]] = [
        ('zlib', zlib.decompress),
        ('gzip', gzip.decompress),
    ]
    try:
        from compression import zstd  # ruff: ignore[import-outside-top-level]
    except ImportError:
        return decoders
    decoders.append(('zstd', zstd.decompress))
    return decoders


def _compress(codec: str, body: bytes) -> bytes:
    """Compress with the codec that decoded the original payload."""
    if codec == 'zlib':
        return zlib.compress(body, 9)
    if codec == 'gzip':
        return gzip.compress(body, 9)
    if codec == 'zstd':
        from compression import zstd  # ruff: ignore[import-outside-top-level]

        return zstd.compress(body, 9)
    return body


def _safe_decode(decoder: Callable[[bytes], bytes], data: bytes) -> bytes | None:
    """Return the decoder's output, or nothing when the payload is not its format."""
    try:
        return decoder(data)
    except Exception:  # ruff: ignore[blind-except] - the payload is foreign data
        return None


def _decode_payload(payload: bytes) -> Iterable[tuple[str, int, bytes]]:
    """Yield every decoding of a payload that succeeds, with its offset."""
    for offset in (0, 4, 8):
        body_input = payload[offset:]
        if not body_input:
            continue
        for kind, decoder in _decoders():
            decoded = _safe_decode(decoder, body_input)
            if decoded is not None:
                yield kind, offset, decoded
        yield 'raw', offset, body_input


def read_flag_cache(path: Path) -> tuple[FlagCacheFile | None, str]:
    """Return the parsed cache and a one-line description of its header.

    The writer logs ``Wrote signatureSize``, ``Wrote signature``, ``Wrote
    compression type`` and then the compressed document, so the file is read as
    that same sequence, in either byte order, and the payload is accepted only if
    it parses as the settings document itself.
    """
    data = path.read_bytes()
    if len(data) < 5:
        return None, f'too short: {len(data)} B'
    for order in ('little', 'big'):
        size = int.from_bytes(data[:4], order)
        if not 0 < size <= len(data) - 5:
            continue
        signature = data[4 : 4 + size]
        compression = data[4 + size]
        payload = data[5 + size :]
        for kind, offset, body in _decode_payload(payload):
            try:
                document = json.loads(body)
            except (ValueError, UnicodeDecodeError):
                continue
            if not isinstance(document, dict):
                continue
            settings = document.get('applicationSettings')
            cache = FlagCacheFile(
                path,
                order,
                size,
                signature,
                compression,
                data,
                document,
                kind,
                offset,
            )
            return cache, (
                f'{order}-endian, signature {size} B {signature[:4].hex()}..., '
                f'compression {compression}, {kind} payload at +{offset}, '
                f'{len(settings) if isinstance(settings, dict) else 0} settings'
            )
    sizes = [int.from_bytes(data[:4], order) for order in ('little', 'big')]
    return None, (
        f'unparsed: sizes {sizes}, bytes 0-8 {data[4:12].hex()}, '
        f'compression {data[4 + min(sizes):]} ({len(data)} B)'
    )


def patch_flag_cache(path: Path) -> str:
    """Set the trust-store flag in a cached settings document.

    The header the writer produced is kept verbatim, including its signature, so
    the run measures whether the cache reader validates that signature against
    the payload rather than only carrying it.
    """
    cache, detail = read_flag_cache(path)
    if cache is None:
        return f'{path.name}: {detail}'
    settings = cache.document.get('applicationSettings')
    if not isinstance(settings, dict):
        return f'{path.name}: {detail}; no applicationSettings'
    settings[EMBEDDED_CA_FLAG] = 'False'
    body = json.dumps(cache.document, separators=(',', ':')).encode()
    packed = _compress(cache.codec, body)
    patched = (
        cache.signature_size.to_bytes(4, cache.order)
        + cache.signature
        + bytes([cache.compression])
        + bytes(cache.payload_offset)
        + packed
    )
    backup = path.with_suffix('.dat.fleasion-original')
    if not backup.exists():
        shutil.copy2(path, backup)
    path.write_bytes(patched)
    return (
        f'{path.name}: {detail}; {EMBEDDED_CA_FLAG}=False, '
        f'{len(packed)} B payload, {len(patched)} B file (was {len(cache.raw)})'
    )


def flag_cache_files() -> list[Path]:
    """Return every flag cache the Player wrote in this session's temp dir."""
    root = Path(tempfile.gettempdir())
    found = sorted(root.glob('Roblox/cache/flag_cache*.dat'))
    if not found:
        found = sorted(root.glob('Roblox*/cache/flag_cache*.dat'))
    return found


def restore_flag_caches(paths: Iterable[Path]) -> None:
    """Put every patched cache back, or drop it when the Player burned it."""
    for path in paths:
        backup = path.with_suffix('.dat.fleasion-original')
        if backup.exists():
            path.write_bytes(backup.read_bytes())
            backup.unlink()


def report_keylog(name: str, path: Path, output: Path) -> None:
    """Report whether the Player's TLS stack wrote a key log, and which labels."""
    if not path.exists():
        record(f'[{name}] keylog: no file at {path}')
        return
    lines = [
        line
        for line in path.read_text(encoding='utf-8', errors='replace').splitlines()
        if line.strip()
    ]
    labels = sorted({line.split(' ', 1)[0] for line in lines})
    record(f'[{name}] keylog: {len(lines)} line(s), labels {labels}')
    for line in lines[:3]:
        record(f'[{name}]   keylog: {line[:120]}')
    (output / f'{name}-keylog.json').write_text(
        json.dumps({'lines': len(lines), 'labels': labels, 'path': str(path)}, indent=2) + '\n',
        encoding='utf-8',
    )


async def build_proxy(
    output: Path, *, exclude_hosts: Iterable[str], force_flag: bool
) -> tuple[FleasionProxy, Path]:
    """Start a real proxy instance with the requested interception policy."""
    work = output / f'certs-{len(exclude_hosts)}-{int(force_flag)}'
    work.mkdir(parents=True, exist_ok=True)
    ca, ca_key = generate_ca(work)
    host_certs = {host: generate_host_cert(host, ca, ca_key, work) for host in CERT_HOSTS}
    default_cert = generate_multi_host_cert('intercept-default', CERT_HOSTS, ca, ca_key, work)
    modifier = CustomFFlagModifier(
        SimpleNamespace(custom_fflags_enabled=False, custom_fflags={}),
        force_ca_flag=force_flag,
    )
    proxy = FleasionProxy(
        texture_stripper=cast('object', SimpleNamespace()),
        cache_scraper=cast('object', SimpleNamespace(enabled=False)),
        host_certs=host_certs,
        default_cert=default_cert,
        upstream_endpoints={},
        explicit_proxy=True,
        tls_splice=False,
        intercept_hosts=set(CERT_HOSTS),
        port=0,
        ca_cert_path=ca,
        ca_key_path=ca_key,
        cert_cache_dir=work,
        custom_fflag_modifier=modifier,
    )
    await proxy.start()
    proxy.set_intercept_excluded_hosts(sorted(exclude_hosts))
    return proxy, ca


def report_player_lines(files: Iterable[Path]) -> None:
    """Print Roblox's own log bodies and highlight the lines that matter."""
    for path in files:
        if 'CrashHandler' in path.name:
            # Reported on its own so its lines are not buried in a body dump
            continue
        if not path.name.endswith('.log') and '.ips' not in path.name:
            continue
        try:
            text = path.read_text(errors='replace')
        except OSError:
            continue
        lines = text.splitlines()
        record(f'--- {path.name} ({len(lines)} lines) ---')
        # the whole body matters: a Player that logs seven lines says by omission
        # that it never reached the network layer
        for line in lines[:40]:
            record(f'    {line[:400]}')
        for extra in lines[40:]:
            if any(token in extra for token in INTERESTING):
                record(f'  * {extra[:300]}')
        settings = [
            f'{number}: {line[:400]}'
            for number, line in enumerate(lines, start=1)
            if any(token in line for token in SETTINGS_TOKENS)
        ]
        record(f'  settings-load lines: {len(settings)}')
        for line in settings[:25]:
            record(f'  S {line}')


def entry_host(entry: dict[str, object]) -> str:
    """Return the host a connection belongs to, from the interception or the proxy line."""
    host = str(entry.get('host') or '')
    first = ' '.join(str(entry.get('first', '')).split())
    if not host and first.startswith('CONNECT '):
        host = first.split(' ')[1].rsplit(':', 1)[0]
    if not host and 'Host: ' in first:
        host = first.split('Host: ', 1)[1].split(' ', 1)[0].strip()
    return host or '?'


def close_tunnels_for(hosts: Iterable[str]) -> int:
    """Drop the open tunnels to the named hosts so their next fetch has to reconnect."""
    wanted = {host.lower() for host in hosts}
    closed = 0
    for entry in TLS_OUTCOMES:
        if entry_host(entry).lower() not in wanted or entry.get('tls'):
            continue
        writer = WRITER_OBJECTS.get(int(entry.get('wid', 0)))  # type: ignore[arg-type]
        if writer is None or writer.is_closing():
            continue
        writer.close()
        closed += 1
    return closed


def connects_after(hosts: Iterable[str], moment: float) -> int:
    """Count connections to the named hosts that were accepted after a moment."""
    wanted = {host.lower() for host in hosts}
    return sum(
        1
        for entry in TLS_OUTCOMES
        if entry_host(entry).lower() in wanted
        and float(entry.get('mono', 0)) >= moment  # type: ignore[arg-type]
    )


def _open_tunnel(raw: socket.socket, host: str) -> str:
    """Ask the proxy for a CONNECT tunnel and return its status line."""
    raw.sendall(f'CONNECT {host}:443 HTTP/1.1\r\nHost: {host}:443\r\n\r\n'.encode())
    head = b''
    while b'\r\n\r\n' not in head:
        chunk = raw.recv(1)
        if not chunk:
            break
        head += chunk
    return head.split(b'\r\n', 1)[0].decode('latin-1')


def _handshake_details(raw: socket.socket, host: str, ca: Path | None) -> dict[str, object]:
    """Handshake with the proxy as a verifying client and report what it presented."""
    ctx = ssl.create_default_context(cafile=str(ca) if ca else None)
    with ctx.wrap_socket(raw, server_hostname=host) as tls:
        cert = tls.getpeercert()
        san = [value for kind, value in cert.get('subjectAltName', ()) if kind == 'DNS']
        chain_getter = getattr(tls, 'get_unverified_chain', None)
        chain = chain_getter() if chain_getter is not None else []
        return {
            'verdict': 'valid',
            'not_after': cert.get('notAfter'),
            'san': san,
            'san_covers_host': host in san,
            'chain_length': len(chain) if chain else None,
        }


def probe_certificate(port: int, host: str, ca: Path | None) -> dict[str, object]:
    """Validate the certificate the proxy presents with a standard TLS client.

    With ``ca`` set the client trusts only our CA and verifies the hostname, so a
    clean result means the chain, the SANs and the validity dates are all sane.
    """
    result: dict[str, object] = {'host': host, 'trust': 'our CA' if ca else 'system roots'}
    try:
        with socket.create_connection(('127.0.0.1', port), timeout=20) as raw:
            result['connect'] = _open_tunnel(raw, host)
            result.update(_handshake_details(raw, host, ca))
    except (OSError, ssl.SSLError) as exc:
        result['verdict'] = f'failed: {type(exc).__name__}: {exc}'
    return result


async def validate_proxy_certificates(output: Path) -> None:
    """Validate every certificate the interception path serves, then the control."""
    hosts = ('assetdelivery.roblox.com', 'sc0.rbxcdn.com', 'clientsettingscdn.roblox.com')
    proxy, ca = await build_proxy(output, exclude_hosts=(), force_flag=False)
    port = proxy.port
    results: list[dict[str, object]] = []
    try:
        for host in hosts:
            result = await asyncio.to_thread(probe_certificate, port, host, ca)
            results.append(result)
            record(
                f'[certs] {host}: {result.get("verdict")} via {result.get("trust")}; '
                f'SAN covers host: {result.get("san_covers_host")}; '
                f'notAfter: {result.get("not_after")}; chain: {result.get("chain_length")}'
            )
        control = await asyncio.to_thread(probe_certificate, port, hosts[0], None)
        results.append(control)
        record(
            f'[certs] control with system roots, {control.get("host")}: '
            f'{control.get("verdict")}'
        )
    finally:
        await proxy.stop()
    (output / 'cert-validation.json').write_text(
        json.dumps(results, indent=2) + '\n', encoding='utf-8'
    )


CRASH_HANDLER_BOILERPLATE = (
    'All use of Roblox services',
    'Handler executable command line',
    'Running the crashpad handler main function',
    'RobloxChannel has been set',
)


def report_crash_handler_lines(name: str, files: Iterable[Path]) -> None:
    """Print the crash handler's own lines, without the crashpad boilerplate."""
    for path in files:
        if 'CrashHandler' not in path.name:
            continue
        try:
            lines = path.read_text(errors='replace').splitlines()
        except OSError as exc:
            record(f'[{name}] crash handler {path.name}: unreadable ({exc})')
            continue
        record(f'[{name}] crash handler {path.name}: {len(lines)} lines')
        for line in lines:
            if any(token in line for token in CRASH_HANDLER_BOILERPLATE):
                continue
            record(f'[{name}]   ch: {line[:300]}')


def report_tls_outcomes(name: str, entries: Iterable[dict[str, object]], output: Path) -> None:
    """Summarise per host how each accepted connection's TLS and request ended."""
    grouped: dict[str, dict[str, object]] = {}
    rows: list[dict[str, object]] = []
    for entry in entries:
        first = ' '.join(str(entry.get('first', '')).split())
        host = str(entry.get('host') or '')
        if not host and first.startswith('CONNECT '):
            host = first.split(' ')[1].rsplit(':', 1)[0]
        if not host and 'Host: ' in first:
            host = first.split('Host: ', 1)[1].split(' ', 1)[0].strip()
        host = host or '?'
        group = grouped.setdefault(
            host,
            {
                'connects': 0,
                'tls_ok': 0,
                'tls_failed': 0,
                'requests': 0,
                'intercepted': 0,
                'up': 0,
                'down': 0,
                'app': 0,
                'versions': [],
                'app_previews': [],
                'errors': [],
                'request_lines': [],
            },
        )
        group['connects'] = int(group['connects']) + 1  # type: ignore[arg-type]
        group['up'] = int(group['up']) + int(entry.get('bytes', 0))  # type: ignore[arg-type, call-overload]
        group['down'] = int(group['down']) + int(entry.get('down', 0))  # type: ignore[arg-type, call-overload]
        group['app'] = int(group['app']) + int(entry.get('app_bytes', 0))  # type: ignore[arg-type, call-overload]
        version = str(entry.get('tls_version') or '')
        versions = group['versions']
        if version and isinstance(versions, list) and version not in versions:
            versions.append(version)
        preview = str(entry.get('app_first') or '')
        previews = group['app_previews']
        if preview and isinstance(previews, list) and preview not in previews and len(previews) < 2:
            previews.append(preview)
        if entry.get('mode') == 'intercepted':
            group['intercepted'] = int(group['intercepted']) + 1  # type: ignore[arg-type]
        tls = str(entry.get('tls') or '')
        if tls == 'ok':
            group['tls_ok'] = int(group['tls_ok']) + 1  # type: ignore[arg-type]
        elif tls:
            group['tls_failed'] = int(group['tls_failed']) + 1  # type: ignore[arg-type]
            errors = group['errors']
            if isinstance(errors, list) and tls not in errors and len(errors) < 3:
                errors.append(tls)
        count = int(entry.get('request_count', 0))  # type: ignore[arg-type]
        if count:
            group['requests'] = int(group['requests']) + count  # type: ignore[arg-type]
            line = str(entry.get('request', ''))
            lines_ = group['request_lines']
            if isinstance(lines_, list) and line and line not in lines_ and len(lines_) < 3:
                lines_.append(line)
        rows.append(
            {
                'host': host,
                'peer': entry.get('peer'),
                'mode': entry.get('mode', 'tunnelled'),
                'bytes_up': entry.get('bytes'),
                'bytes_down': entry.get('down'),
                'tls': tls,
                'request': entry.get('request'),
            }
        )
    base = min((float(entry.get('mono', 0)) for entry in entries), default=0.0)  # type: ignore[arg-type]
    if not grouped:
        record(f'[{name}] host outcomes: no connections reached the proxy')
        return
    for host in sorted(grouped):
        group = grouped[host]
        errors = group['errors'] if isinstance(group['errors'], list) else []
        request_lines = group['request_lines'] if isinstance(group['request_lines'], list) else []
        versions = ','.join(sorted(group['versions'])) if isinstance(group['versions'], list) else ''
        previews = group['app_previews'] if isinstance(group['app_previews'], list) else []
        detail = f' ({errors[0][:160]})' if errors else ''
        mode = 'intercepted' if int(group['intercepted']) else 'tunnelled'  # type: ignore[arg-type]
        first_seen = min(
            (
                float(entry.get('mono', 0)) - base  # type: ignore[arg-type]
                for entry in entries
                if entry_host(entry) == host
            ),
            default=0.0,
        )
        record(
            f'[{name}] host {host} [{mode}]: {group["connects"]} connect(s) '
            f'from {first_seen:.1f}s, up {group["up"]} B (app {group["app"]} B), '
            f'down {group["down"]} B, {group["tls_ok"]} TLS completed '
            f'({versions or "no handshake"}), {group["tls_failed"]} TLS failed, '
            f'{group["requests"]} request(s){detail}'
        )
        for preview in previews:
            record(f'[{name}]   app bytes after handshake: {preview[:120]!r}')
        for line in request_lines:
            record(f'[{name}]   request: {line!r}')
    try:
        (output / f'{name}-tls-outcomes.json').write_text(
            json.dumps(rows, indent=2) + '\n', encoding='utf-8'
        )
    except OSError as exc:
        record(f'[{name}] host outcomes not written: {exc}')


def scan_player_binary(binary: Path, output: Path) -> dict[str, object]:
    """Count the verification machinery inside the Player binary.

    ROUTING5 section 6 established the Player validates against a file or embedded
    CA bundle and never calls ``SecTrust``.  A chain the bundle accepted can still
    be refused by a public-key pin or by Certificate Transparency, so these counts
    say whether either layer exists in this build at all.
    """
    body = binary.read_bytes()
    groups = {'ct': CT_TOKENS, 'pinning': PINNING_TOKENS, 'trust_store': TRUST_STORE_TOKENS}
    counts: dict[str, object] = {}
    record(f'[scan] {binary.name}: {len(body)} bytes')
    for group, tokens in groups.items():
        found = {token: body.count(token.encode()) for token in tokens}
        counts[group] = found
        present = {token: count for token, count in found.items() if count}
        record(f'[scan] {group}: {present or "none of the tokens present"}')
    (output / 'binary-scan.json').write_text(json.dumps(counts, indent=2) + '\n', encoding='utf-8')
    return counts


def fetch_through_tunnel(proxy_port: int, url: str) -> bytes:
    """Fetch a URL through the proxy, which tunnels the host instead of terminating it."""
    opener = urllib.request.build_opener(
        urllib.request.ProxyHandler({'https': f'http://127.0.0.1:{proxy_port}'})
    )
    with opener.open(url, timeout=45) as response:
        return response.read()


def fetch_asset_through_tunnel(proxy_port: int, asset_id: str) -> tuple[bytes, str]:
    """Return the image Roblox serves for one asset id, fetched through tunnels only.

    ``thumbnails.roblox.com`` answers anonymously and names a CDN URL, which is the
    same two-step the Player performs.  Both requests go through the proxy's tunnel
    path, so no certificate of ours is presented anywhere.
    """
    meta_url = f'https://thumbnails.roblox.com/v1/assets?assetIds={asset_id}&size=150x150&format=Png'
    meta = json.loads(fetch_through_tunnel(proxy_port, meta_url))
    entries = meta.get('data') if isinstance(meta, dict) else None
    for entry in entries if isinstance(entries, list) else []:
        image_url = entry.get('imageUrl') if isinstance(entry, dict) else None
        if isinstance(image_url, str) and image_url:
            return fetch_through_tunnel(proxy_port, image_url), image_url
    msg = f'no imageUrl for asset {asset_id}'
    raise ValueError(msg)


def fetch_plain(url: str) -> tuple[int, bytes, dict[str, str]]:
    """Fetch over plain HTTP with no proxy and no certificate in the path."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(url, timeout=20) as response:
            return response.status, response.read(), dict(response.headers)
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(), dict(exc.headers)


async def run_cache_prototype(proxy_port: int, output: Path) -> dict[str, object]:
    """Fetch a real asset through the tunnel, then serve it back over plain HTTP.

    Those two halves are the no-interception replacement path: the bytes arrive
    while every Roblox connection stays a tunnel, and they are then served from the
    cache of Roblox's own assets with no certificate for anyone to verify.
    """
    from fleasion.cache.cache_manager import CacheManager  # ruff: ignore[import-outside-top-level]

    cache = CacheManager()
    delivered = b''
    asset_id = CACHE_ASSET_IDS[0]
    source_url = ''
    failure = ''
    for candidate in CACHE_ASSET_IDS:
        try:
            body, image_url = await asyncio.to_thread(
                fetch_asset_through_tunnel, proxy_port, candidate
            )
        except (OSError, urllib.error.URLError, ValueError) as exc:
            failure = f'{type(exc).__name__}: {exc}'
            continue
        if not body:
            failure = 'empty body'
            continue
        delivered, asset_id, source_url = body, candidate, image_url
        break
    result: dict[str, object] = {
        'asset_id': asset_id,
        'source_url': source_url,
        'tunnel_bytes': len(delivered),
    }
    if not delivered:
        record(f'[cache] no asset arrived through the tunnel: {failure}')
        result['error'] = failure or 'no body'
        (output / 'cache-prototype.json').write_text(
            json.dumps(result, indent=2) + '\n', encoding='utf-8'
        )
        return result
    digest = hashlib.sha256(delivered).hexdigest()
    record(
        f'[cache] tunnel delivered {len(delivered)} B for asset {asset_id} '
        f'from {source_url} sha256={digest[:16]}'
    )
    cache.store_raw_asset(asset_id, CACHE_ASSET_TYPE, delivered)
    stored = cache.get_raw_asset(asset_id, CACHE_ASSET_TYPE) or b''
    record(f'[cache] cache stored {len(stored)} B byte-identical: {stored == delivered}')
    server = AssetCacheServer(cache.get_raw_asset)
    await server.start()
    try:
        status, body, headers = await asyncio.to_thread(
            fetch_plain, f'{server.url}/asset/{CACHE_ASSET_TYPE}/{asset_id}'
        )
        hit_digest = hashlib.sha256(body).hexdigest()
        result.update(
            hit_status=status,
            hit_bytes=len(body),
            hit_matches_tunnel=hit_digest == digest,
            hit_source=headers.get('X-Fleasion-Source'),
        )
        record(
            f'[cache] plaintext hit: status={status} source={headers.get("X-Fleasion-Source")} '
            f'{len(body)} B sha256={hit_digest[:16]} matches tunnel copy: {hit_digest == digest}'
        )
        status, body, headers = await asyncio.to_thread(
            fetch_plain, f'{server.url}/asset/{CACHE_ASSET_TYPE}/{CACHE_MISS_ID}'
        )
        result.update(miss_status=status, miss_source=headers.get('X-Fleasion-Source'))
        record(f'[cache] plaintext miss: status={status} source={headers.get("X-Fleasion-Source")}')
        replacement = b'fleasion-replacement:' + bytes.fromhex(digest) + b'\n'
        server.set_replacements({(asset_id, CACHE_ASSET_TYPE): replacement})
        status, body, headers = await asyncio.to_thread(
            fetch_plain, f'{server.url}/asset/{CACHE_ASSET_TYPE}/{asset_id}'
        )
        result.update(
            replacement_status=status,
            replacement_bytes=len(body),
            replacement_source=headers.get('X-Fleasion-Source'),
            replacement_served=body == replacement,
        )
        record(
            f'[cache] plaintext replacement: status={status} '
            f'source={headers.get("X-Fleasion-Source")} {len(body)} B '
            f'body is the replacement: {body == replacement}'
        )
        stats = server.stats.as_dict()
        result['stats'] = stats
        record(f'[cache] server stats: {json.dumps(stats)}')
    finally:
        await server.stop()
    try:
        shutil.copy2(cache.get_raw_asset_path(asset_id, CACHE_ASSET_TYPE), output / 'cache-asset.raw')
    except OSError as exc:
        record(f'[cache] artifact copy failed: {exc}')
    (output / 'cache-prototype.json').write_text(json.dumps(result, indent=2) + '\n', encoding='utf-8')
    return result


async def run_variant(
    name: str,
    binary: Path,
    output: Path,
    service: str | None,
    *,
    intercept: bool,
    exclude_warmup: bool,
    force_flag: bool,
    arm_after: float = 0.0,
    seed_settings: bool = False,
    seed_bundle_ca: bool = False,
    empty_bundle_store: bool = False,
    env_store: bool = False,
    seed_resource_ca: bool = False,
    seed_cert_paths: bool = False,
    seed_startup_settings: bool = False,
    curl_ca: bool = False,
    trust_keychain: bool = False,
    keylog: bool = False,
    patch_cache: bool = False,
    cache_prototype: bool = False,
    exclude_hosts: Iterable[str] = (),
    arm_hosts: Iterable[str] = (),
) -> dict[str, object]:
    """Run one launch variant and collect the evidence it produced."""
    logs_before = snapshot(LOG_ROOT)
    crashes_before = snapshot(CRASH_ROOT)
    proxy: FleasionProxy | None = None
    port: int | None = None
    extra_env: dict[str, str] = {}
    patched_caches: list[Path] = []
    keylog_path: Path | None = None
    tunnels: list[dict[str, object]] = []
    if intercept:
        # Every host we hold a certificate for has to be excluded, not just the
        # original interception set, or a "tunnel only" launch still terminates some
        exclude = CERT_HOSTS if exclude_warmup else ()
        # A host kept on the tunnel for good: the settings endpoints can then
        # answer while only the asset hosts are terminated
        exclude = tuple(dict.fromkeys((*exclude, *exclude_hosts)))
        proxy, ca_path = await build_proxy(
            output, exclude_hosts=exclude, force_flag=force_flag
        )
        if seed_settings:
            record(f'[{name}] keychain: {trust_ca(ca_path) or "CA trusted"}')
            record(f'[{name}] startup settings: {seed_local_settings(binary, enabled=True)}')
        if seed_bundle_ca:
            record(f'[{name}] bundle CA store: {add_ca_to_bundle(binary, ca_path)}')
        if empty_bundle_store:
            record(f'[{name}] bundle CA store: {empty_bundle_ca(binary)}')
        if seed_resource_ca:
            record(f'[{name}] Resources CA store: {add_ca_to_resource_store(binary, ca_path)}')
        if seed_cert_paths:
            record(f'[{name}] CA paths: {seed_trust_store_paths(binary, ca_path)}')
        if seed_startup_settings:
            record(f'[{name}] startup settings: {seed_local_settings(binary, enabled=True)}')
        if trust_keychain:
            record(f'[{name}] keychain: {trust_ca(ca_path) or "CA trusted"}')
        if curl_ca:
            extra_env.update(curl_trust_environment(binary, ca_path, output / f'curlca-{name}'))
            record(f'[{name}] curl trust: {json.dumps(extra_env)}')
        if env_store:
            extra_env = openssl_trust_environment(ca_path, output / f'envstore-{name}')
            record(f'[{name}] environment: {json.dumps(extra_env)}')
        if keylog:
            keylog_path = output / f'keys-{name}.log'
            keylog_path.unlink(missing_ok=True)
            extra_env['SSLKEYLOGFILE'] = str(keylog_path)
            record(f'[{name}] keylog: SSLKEYLOGFILE={keylog_path}')
        if patch_cache:
            patched_caches = flag_cache_files()
            if not patched_caches:
                record(f'[{name}] flag cache: none under {Path(tempfile.gettempdir())}')
            (output / 'cache').mkdir(parents=True, exist_ok=True)
            for cache_path in patched_caches:
                shutil.copy2(cache_path, output / 'cache' / f'{name}-{cache_path.name}')
                record(f'[{name}] flag cache: {patch_flag_cache(cache_path)}')
        port = proxy.port
        record(
            f'[{name}] proxy on 127.0.0.1:{port}; '
            f'{"tunnelling" if exclude_warmup else "intercepting"} the intercepted hosts; '
            f'force_ca_flag={force_flag}'
        )
    if service is not None:
        setting = set_system_proxy(service, port)
        if setting:
            record(f'[{name}] system proxy: {setting[:600]}')
    tunnel_start = len(PROBE_RECORDS)
    tls_start = len(TLS_OUTCOMES)
    player_tls_end = tls_start
    cache_result: dict[str, object] | None = None
    try:
        # The launch has to leave this thread: the proxy is an asyncio server on this
        # loop, and blocking here means it never accepts the Player's connections
        running = asyncio.ensure_future(
            asyncio.to_thread(
                launch, binary, seconds=LAUNCH_SECONDS, env_proxy=port, extra_env=extra_env
            )
        )
        if proxy is not None and arm_after:
            targets = frozenset(arm_hosts) or frozenset(INTERCEPT_HOSTS)
            eligible = set(CERT_HOSTS) | set(targets)
            for attempt in range(1, ARM_ATTEMPTS + 1):
                await asyncio.sleep(arm_after if attempt == 1 else ARM_RETRY_SECONDS)
                armed_at = time.monotonic()
                proxy.set_intercept_hosts(eligible)
                proxy.set_intercept_excluded_hosts(sorted(eligible - set(targets)))
                closed = close_tunnels_for(targets)
                record(
                    f'[{name}] arm attempt {attempt}: intercepting only {sorted(targets)}; '
                    f'dropped {closed} open tunnel(s) so the next fetch must reconnect'
                )
                if running.done():
                    record(f'[{name}] the Player ended before the armed host was exercised')
                    break
                await asyncio.sleep(ARM_SETTLE_SECONDS)
                seen = connects_after(targets, armed_at)
                record(f'[{name}] armed window: {seen} new connection(s) to the armed host(s)')
                if seen:
                    break
        outcome = await running
        # The Player's own host table ends here: a prototype fetch afterwards would
        # otherwise be counted as Player traffic
        player_tls_end = len(TLS_OUTCOMES)
        if cache_prototype and proxy is not None:
            cache_result = await run_cache_prototype(proxy.port, output)
        if proxy is not None:
            tunnels = list(PROBE_RECORDS[tunnel_start:])
            record(f'[{name}] connections accepted by the proxy: {len(tunnels)}')
    finally:
        if proxy is not None:
            await proxy.stop()
        if service is not None:
            set_system_proxy(service, None)
        if seed_settings:
            seed_local_settings(binary, enabled=False)
        if seed_bundle_ca:
            restore_bundle_ca(binary)
        if empty_bundle_store:
            restore_empty_bundle_ca(binary)
        if seed_resource_ca:
            restore_resource_ca(binary)
        restore_flag_caches(patched_caches)
        if seed_cert_paths:
            restore_trust_store_paths(binary)
        if seed_startup_settings:
            seed_local_settings(binary, enabled=False)

    logs = collect_new(LOG_ROOT, logs_before, output / 'logs', name)
    crashes = collect_new(CRASH_ROOT, crashes_before, output / 'logs', name)
    record(
        f'[{name}] duration={outcome.get("duration")}s '
        f'expired={outcome.get("expired")} returncode={outcome.get("returncode")} '
        f'signal={outcome.get("signal")}'
    )
    report_crash_handler_lines(name, logs)
    for tunnel in tunnels:
        flat = ' '.join(str(tunnel.get('first', '')).split())
        record(
            f'[{name}] tunnel from {tunnel.get("peer")}: '
            f'{tunnel.get("bytes")} bytes: {flat[:220]!r}'
        )
    for sample in outcome.get('samples', []):  # type: ignore[union-attr]
        record(f'[{name}] {str(sample)[:600]}')
    record(f'[{name}] Roblox logs: {[path.name for path in logs] or "none"}')
    record(f'[{name}] crash reports: {[path.name for path in crashes] or "none"}')
    if outcome.get('error'):
        record(f'[{name}] launch error: {outcome["error"]}')
    if outcome.get('output'):
        record(f'[{name}] process output tail:')
        for line in str(outcome['output']).splitlines()[-15:]:
            record(f'    {line[:200]}')
    report_tls_outcomes(name, TLS_OUTCOMES[tls_start:player_tls_end], output)
    if keylog_path is not None:
        report_keylog(name, keylog_path, output)
    report_player_lines(logs)
    # Exercised means the proxy actually terminated a connection to the armed host,
    # which is decided when the CONNECT line is read rather than when it was accepted
    exercised = any(
        entry.get('mode') == 'intercepted' and entry_host(entry) in set(arm_hosts)
        for entry in TLS_OUTCOMES[tls_start:]
    )
    if arm_hosts:
        record(f'[{name}] armed host exercised: {exercised}')
    return {
        'name': name,
        'armed_exercised': exercised,
        'outcome': {k: v for k, v in outcome.items() if k != 'output'},
        'logs': [p.name for p in logs],
        'tunnels': tunnels,
        'cache_prototype': cache_result,
    }


ARM_ATTEMPTS = 3
ARM_RETRY_SECONDS = 6.0
ARM_SETTLE_SECONDS = 6.0

PROBE_RECORDS: list[dict[str, object]] = []
TLS_OUTCOMES: list[dict[str, object]] = []
TLS_BY_WRITER: dict[int, dict[str, object]] = {}
WRITER_OBJECTS: dict[int, asyncio.StreamWriter] = {}


def main() -> int:
    output = Path(os.environ.get('PLAYER_OUTPUT', 'player-output'))
    output.mkdir(parents=True, exist_ok=True)
    if sys.platform != 'darwin':
        record('not macOS: the Player launch is skipped')
        return 0
    return asyncio.run(_run(output))


async def _run(output: Path) -> int:
    record(f'macOS {run(["sw_vers", "-productVersion"])} on {run(["uname", "-m"])}')
    binary = fetch_player(output)
    if binary is None:
        record('FAIL: the Player executable is missing from the archive')
        return 1
    record(f'player binary: {binary} ({binary.stat().st_size} bytes)')
    scan_player_binary(binary, output)
    service = network_service()
    record(f'network service for the proxy: {service!r}')
    # the handler appends into this very list, so it must be the one read below
    install_proxy_probe(PROBE_RECORDS)
    await validate_proxy_certificates(output)

    variants = [
        ('baseline', {'intercept': False, 'exclude_warmup': False, 'force_flag': False}),
        (
            'tunnel+cache',
            {
                'intercept': True,
                'exclude_warmup': True,
                'force_flag': False,
                'cache_prototype': True,
            },
        ),
        ('cold', {'intercept': True, 'exclude_warmup': False, 'force_flag': False}),
        ('warmup', {'intercept': True, 'exclude_warmup': True, 'force_flag': False}),
                # Never terminates TLS for any host: the pure-tunnel control for the
        # comparison with every intercept variant
        ('tunnel', {'intercept': True, 'exclude_warmup': True, 'force_flag': False}),
        # The Player's HTTP stack is the bundled libcurl, whose OpenSSL reads
        # SSLKEYLOGFILE; if it writes keys, a tunnel can be read without any CA
        (
            'tunnel+keylog',
            {
                'intercept': True,
                'exclude_warmup': True,
                'force_flag': False,
                'keylog': True,
            },
        ),
        # Which store decides: everything tunnels (so the Player sees Roblox's real
        # certificates) while the shipped CA list is emptied.  Unchanged behaviour
        # means the file is not read; a total failure means it is
        (
            'tunnel+emptystore',
            {
                'intercept': True,
                'exclude_warmup': True,
                'force_flag': False,
                'empty_bundle_store': True,
            },
        ),
        (
            'warmup+flag',
            {'intercept': True, 'exclude_warmup': True, 'force_flag': True}),
        # The settings cache is read before the first fetch; carry the trust-store
        # switch in it, with our CA in the file store that switch selects
        (
            'cold+flagcache',
            {
                'intercept': True,
                'exclude_warmup': False,
                'force_flag': True,
                'seed_bundle_ca': True,
                'patch_cache': True,
            },
        ),
        (
            'cold+settings',
            {
                'intercept': True,
                'exclude_warmup': False,
                'force_flag': True,
                'seed_settings': True,
            },
        ),
        (
            'cold+ca',
            {
                'intercept': True,
                'exclude_warmup': False,
                'force_flag': True,
                'seed_bundle_ca': True,
            },
        ),
        # The settings endpoints stay on the tunnel for the whole launch, so the
        # Player can boot and only asset traffic is terminated
        (
            'cold+settingstunnel',
            {
                'intercept': True,
                'exclude_warmup': False,
                'force_flag': True,
                'exclude_hosts': (
                    'clientsettingscdn.roblox.com',
                    'ecsv2.roblox.com',
                ),
            },
        ),
        # The settings hosts answer, so the boot reaches its cache read at ~1.5 s
        # and only asks for assets at ~4 s: flip the trust-store switch in that
        # cache and put our CA in the file store the switch selects
        # Every trust-store path the binary could resolve, seeded with our CA,
        # while the settings hosts stay tunnelled so the boot reaches assets
        # The three local channels, each with the settings hosts tunnelled so
        # the boot reaches assets: bundle settings JSON, curl trust variables,
        # and the system keychain
        (
            'cold+settingstunnel+localsettings',
            {
                'intercept': True,
                'exclude_warmup': False,
                'force_flag': True,
                'seed_startup_settings': True,
                'exclude_hosts': (
                    'clientsettingscdn.roblox.com',
                    'ecsv2.roblox.com',
                ),
            },
        ),
        (
            'cold+settingstunnel+curlca',
            {
                'intercept': True,
                'exclude_warmup': False,
                'force_flag': True,
                'curl_ca': True,
                'exclude_hosts': (
                    'clientsettingscdn.roblox.com',
                    'ecsv2.roblox.com',
                ),
            },
        ),
        (
            'cold+settingstunnel+keychain',
            {
                'intercept': True,
                'exclude_warmup': False,
                'force_flag': True,
                'trust_keychain': True,
                'exclude_hosts': (
                    'clientsettingscdn.roblox.com',
                    'ecsv2.roblox.com',
                ),
            },
        ),
        # The local settings file is read at 1.25 s, long before the first asset
        # handshake, so flag-off at startup can be combined with each store the
        # flag could select
        (
            'cold+settingstunnel+localsettings+allpaths',
            {
                'intercept': True,
                'exclude_warmup': False,
                'force_flag': True,
                'seed_startup_settings': True,
                'seed_cert_paths': True,
                'exclude_hosts': (
                    'clientsettingscdn.roblox.com',
                    'ecsv2.roblox.com',
                ),
            },
        ),
        (
            'cold+settingstunnel+localsettings+curlca',
            {
                'intercept': True,
                'exclude_warmup': False,
                'force_flag': True,
                'seed_startup_settings': True,
                'curl_ca': True,
                'exclude_hosts': (
                    'clientsettingscdn.roblox.com',
                    'ecsv2.roblox.com',
                ),
            },
        ),
        (
            'cold+settingstunnel+localsettingsfull',
            {
                'intercept': True,
                'exclude_warmup': False,
                'force_flag': True,
                'seed_startup_settings': True,
                'seed_cert_paths': True,
                'curl_ca': True,
                'trust_keychain': True,
                'exclude_hosts': (
                    'clientsettingscdn.roblox.com',
                    'ecsv2.roblox.com',
                ),
            },
        ),
        (
            'cold+settingstunnel+allpaths',
            {
                'intercept': True,
                'exclude_warmup': False,
                'force_flag': True,
                'seed_cert_paths': True,
                'exclude_hosts': (
                    'clientsettingscdn.roblox.com',
                    'ecsv2.roblox.com',
                ),
            },
        ),
        (
            'cold+settingstunnel+cache',
            {
                'intercept': True,
                'exclude_warmup': False,
                'force_flag': True,
                'seed_bundle_ca': True,
                'patch_cache': True,
                'exclude_hosts': (
                    'clientsettingscdn.roblox.com',
                    'ecsv2.roblox.com',
                ),
            },
        ),
        # The two trust-store switches this build exposes without patching: the
        # OpenSSL default-store environment overrides, and the literal
        # Resources/cacert.pem path its own certs-path lookup names
        (
            'cold+envstore',
            {
                'intercept': True,
                'exclude_warmup': False,
                'force_flag': True,
                'env_store': True,
            },
        ),
        (
            'cold+resourcesca',
            {
                'intercept': True,
                'exclude_warmup': False,
                'force_flag': True,
                'seed_bundle_ca': True,
                'seed_resource_ca': True,
            },
        ),
        (
            'warmup+arm',
            {
                'intercept': True,
                'exclude_warmup': True,
                'force_flag': True,
                'arm_after': 10.0,
            },
        ),
        # The asset question: tunnel the whole boot, then terminate exactly one
        # asset host while the Player is still running, and drop its open tunnels
        # so the next fetch has to come through the interception path
        (
            'warmup+arm-assetdelivery',
            {
                'intercept': True,
                'exclude_warmup': True,
                'force_flag': True,
                'arm_after': 5.0,
                'arm_hosts': ('assetdelivery.roblox.com',),
                'launches': 2,
            },
        ),
        (
            'warmup+arm-sc0',
            {
                'intercept': True,
                'exclude_warmup': True,
                'force_flag': True,
                'arm_after': 5.0,
                'arm_hosts': ('sc0.rbxcdn.com',),
                'launches': 2,
            },
        ),
        (
            'warmup+arm-fts',
            {
                'intercept': True,
                'exclude_warmup': True,
                'force_flag': True,
                'arm_after': 5.0,
                'arm_hosts': ('fts.rbxcdn.com',),
            },
        ),
        # fts is fetched once at ~3.6 s and never again, so a 5 s arm has nothing
        # left to catch; arm before that first fetch instead of reporting a miss
        (
            'warmup+arm-fts-early',
            {
                'intercept': True,
                'exclude_warmup': True,
                'force_flag': True,
                'arm_after': 1.5,
                'arm_hosts': ('fts.rbxcdn.com',),
                'launches': 3,
            },
        ),
    ]
    selection = os.environ.get('PLAYER_VARIANTS', '').strip()
    if selection:
        parts = [part.strip() for part in selection.split(',') if part.strip()]
        expanded: list[tuple[str, dict[str, Any]]] = []
        for part in parts:
            base, _, count_text = part.partition('*')
            # A first Player launch on a fresh runner never dials Roblox, so a
            # variant that has to see network traffic asks for a primer run
            repeat = int(count_text) if count_text.isdigit() else 1
            matches = [variant for variant in variants if variant[0] == base]
            for _ in range(repeat):
                expanded.extend(matches)
        variants = expanded
        record(f'variant filter: {parts}')
    results: list[dict[str, object]] = []
    for name, options in variants:
        launches = int(options.pop('launches', 1))  # type: ignore[arg-type]
        for launch in range(1, launches + 1):
            label = name if launch == 1 else f'{name}#{launch}'
            result = await run_variant(label, binary, output, service, **options)
            results.append(result)
            if result.get('armed_exercised') or not options.get('arm_hosts'):
                break
            # The Player dials some hosts only in some sessions, so a window that
            # was never hit is retried rather than reported as a finding
            record(f'[{label}] armed host never dialled; relaunching {name} to retry')
            await asyncio.sleep(2)
        await asyncio.sleep(2)

    summary = output / 'variants.json'
    summary.write_text(json.dumps(results, indent=2) + '\n', encoding='utf-8')
    record('--- summary ---')
    for item in results:
        record(json.dumps(item['outcome'], sort_keys=True))
    record('artifacts: player-output/ (logs/, variants.json, RobloxPlayer.zip)')
    for item in results:
        record(f"verdict {item['name']}: {json.dumps(item['outcome'], sort_keys=True)}")
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
