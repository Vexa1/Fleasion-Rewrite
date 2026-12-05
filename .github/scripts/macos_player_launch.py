"""Launch the shipping Roblox Player with the two settings hosts tunnelled.

This is the one measured configuration that outlives the Player's first settings
fetch: ``clientsettingscdn.roblox.com`` and ``ecsv2.roblox.com`` stay on the
proxy's tunnel for the whole launch while every asset host is TLS-terminated.
ROUTING5 section 24 records why it cannot be the shipping default.

Each launch runs its own Player process.  The script records the Player's exit
status or signal, how long it lived, Roblox's own ``~/Library/Logs/Roblox`` file
and any ``DiagnosticReports`` entry, then prints the interesting lines.
Everything is copied under ``PLAYER_OUTPUT`` so the workflow can upload it.

The script never patches certificate verification logic; it only changes which
connections the proxy terminates.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import signal
import socket
import ssl
import subprocess
import sys
import time
import urllib.request
import zipfile
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING, Any, cast

from fleasion.proxy.addons.custom_fflags import CustomFFlagModifier
from fleasion.proxy.server import INTERCEPT_HOSTS, FleasionProxy
from fleasion.utils.certs import generate_ca, generate_host_cert, generate_multi_host_cert

if TYPE_CHECKING:
    from collections.abc import Iterable, Mapping

VERSION_HOST = 'clientsettingscdn.roblox.com'
VERSION_PATH = '/v2/client-version/MacPlayer'
PLAYER_SETUP_BASE = 'https://setup.rbxcdn.com/mac/'
# The two hosts the measured configuration leaves on the tunnel for the whole
# launch: the settings document and the counters endpoint
SETTINGS_TUNNEL_HOSTS = ('clientsettingscdn.roblox.com', 'ecsv2.roblox.com')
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
    record(
        f'codesign verify: {run(["codesign", "--verify", "--deep", "--strict", str(bundle_root)])}'
    )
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


def collect_new(
    directory: Path, before: dict[Path, float], destination: Path, tag: str
) -> list[Path]:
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

    async def session(
        self: Any, first: Any, reader: Any, writer: Any, host: str, **kwargs: Any
    ) -> Any:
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


COMPILED_CERT_FILE = '/_work/openssl/openssl/tmp/macos/x86_64/ssl/cert.pem'
COMPILED_CERT_DIR = '/_work/openssl/openssl/tmp/macos/x86_64/ssl/certs'


async def build_proxy(output: Path, *, exclude_hosts: Iterable[str]) -> tuple[FleasionProxy, Path]:
    """Start a real proxy instance with the settings hosts kept on the tunnel."""
    excluded = tuple(exclude_hosts)
    work = output / f'certs-{len(excluded)}'
    work.mkdir(parents=True, exist_ok=True)
    ca, ca_key = generate_ca(work)
    host_certs = {host: generate_host_cert(host, ca, ca_key, work) for host in CERT_HOSTS}
    default_cert = generate_multi_host_cert('intercept-default', CERT_HOSTS, ca, ca_key, work)
    modifier = CustomFFlagModifier(
        SimpleNamespace(custom_fflags_enabled=False, custom_fflags={}),
        force_ca_flag=True,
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
    proxy.set_intercept_excluded_hosts(sorted(excluded))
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
    proxy, ca = await build_proxy(output, exclude_hosts=())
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
            f'[certs] control with system roots, {control.get("host")}: {control.get("verdict")}'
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
        versions = (
            ','.join(sorted(group['versions'])) if isinstance(group['versions'], list) else ''
        )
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


async def run_variant(
    name: str,
    binary: Path,
    output: Path,
    service: str | None,
    *,
    exclude_hosts: Iterable[str],
) -> dict[str, object]:
    """Run the settings-tunnel launch and collect the evidence it produced."""
    logs_before = snapshot(LOG_ROOT)
    crashes_before = snapshot(CRASH_ROOT)
    excluded = tuple(exclude_hosts)
    proxy, _ca_path = await build_proxy(output, exclude_hosts=excluded)
    port = proxy.port
    record(
        f'[{name}] proxy on 127.0.0.1:{port}; tunnelling '
        f'{", ".join(sorted(excluded))} for the whole launch; force_ca_flag=True'
    )
    if service is not None:
        setting = set_system_proxy(service, port)
        if setting:
            record(f'[{name}] system proxy: {setting[:600]}')
    tunnel_start = len(PROBE_RECORDS)
    tls_start = len(TLS_OUTCOMES)
    try:
        # The launch has to leave this thread: the proxy is an asyncio server on this
        # loop, and blocking here means it never accepts the Player's connections
        outcome = await asyncio.to_thread(launch, binary, seconds=LAUNCH_SECONDS, env_proxy=port)
        # The Player's own host table ends here, before the report is written
        player_tls_end = len(TLS_OUTCOMES)
        tunnels = list(PROBE_RECORDS[tunnel_start:])
        record(f'[{name}] connections accepted by the proxy: {len(tunnels)}')
    finally:
        await proxy.stop()
        if service is not None:
            set_system_proxy(service, None)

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
    report_player_lines(logs)
    return {
        'name': name,
        'outcome': {k: v for k, v in outcome.items() if k != 'output'},
        'logs': [p.name for p in logs],
        'tunnels': tunnels,
    }


PROBE_RECORDS: list[dict[str, object]] = []
TLS_OUTCOMES: list[dict[str, object]] = []
TLS_BY_WRITER: dict[int, dict[str, object]] = {}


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
        (
            'cold+settingstunnel',
            {'exclude_hosts': SETTINGS_TUNNEL_HOSTS},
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
            if not matches:
                record(f'unknown variant: {base}')
                continue
            for index in range(1, repeat + 1):
                label = base if index == 1 else f'{base}#{index}'
                for _, options in matches:
                    expanded.append((label, options))
        variants = expanded
        record(f'variant filter: {parts}')
    results: list[dict[str, object]] = []
    for name, options in variants:
        result = await run_variant(name, binary, output, service, **options)
        results.append(result)
        await asyncio.sleep(2)
    if not results:
        record('FAIL: no variant ran')
        return 1

    summary = output / 'variants.json'
    summary.write_text(json.dumps(results, indent=2) + '\n', encoding='utf-8')
    record('--- summary ---')
    for item in results:
        record(json.dumps(item['outcome'], sort_keys=True))
    record('artifacts: player-output/ (logs/, variants.json, RobloxPlayer.zip)')
    for item in results:
        record(f'verdict {item["name"]}: {json.dumps(item["outcome"], sort_keys=True)}')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
