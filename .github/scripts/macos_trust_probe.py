"""Verify the macOS trust-store delivery and audit the Player on a real Darwin host.

Run on a macOS runner by `.github/workflows/macos-trust-probe.yml`.  The script
never touches the network except for the live Roblox endpoints it is meant to
measure, and it writes a Markdown report to `$GITHUB_STEP_SUMMARY` when set.

Exit status is 0 only when the settings response delivered by the proxy carries
`DFFlagHttpUseEmbeddedCaCerts=False` as valid JSON and the warmup tunnel returned
the genuine certificate chain.
"""

from __future__ import annotations

import asyncio
import hashlib
import http.client
import json
import os
import platform
import shutil
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import urllib.request
import zipfile
from pathlib import Path
from types import SimpleNamespace
from typing import TYPE_CHECKING, cast

if TYPE_CHECKING:
    from collections.abc import Iterable

from fleasion.proxy.addons.custom_fflags import EMBEDDED_CA_FLAG, CustomFFlagModifier
from fleasion.proxy.server import INTERCEPT_HOSTS, FleasionProxy
from fleasion.utils.certs import generate_ca, generate_host_cert, generate_multi_host_cert

SETTINGS_HOST = 'clientsettingscdn.roblox.com'
SETTINGS_PATH = '/v2/settings/application/MacDesktopClient'
VERSION_PATH = '/v2/client-version/MacPlayer'
PLAYER_SETUP_BASE = 'https://setup.rbxcdn.com/mac/'

REPORT: list[str] = []
FAILURES: list[str] = []


def record(line: str) -> None:
    """Print and keep one report line."""
    print(line, flush=True)
    REPORT.append(line)


def fail(line: str) -> None:
    """Record a line that makes the probe fail."""
    record(f'FAIL: {line}')
    FAILURES.append(line)


def run(command: Iterable[str], *, timeout: float = 120.0) -> str:
    """Return trimmed stdout of a command, empty when it cannot run."""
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


def _dechunk(payload: bytes) -> bytes:
    out = bytearray()
    rest = payload
    while rest:
        size_line, _, rest = rest.partition(b'\r\n')
        try:
            size = int(size_line.split(b';', 1)[0], 16)
        except ValueError:
            return bytes(out)
        if size == 0:
            return bytes(out)
        out += rest[:size]
        rest = rest[size + 2 :]
    return bytes(out)


def _split(response: tuple[str, bytes]) -> tuple[str, str, bytes]:
    peer, body = response
    head, _, payload = body.partition(b'\r\n\r\n')
    status = head.split(b'\r\n', 1)[0].decode(errors='replace') if head else '<none>'
    first_line = payload.split(b'\r\n', 1)[0]
    if (first_line and all(c in b'0123456789abcdefABCDEF' for c in first_line)) or (
        b'transfer-encoding: chunked' in head.lower()
    ):
        payload = _dechunk(payload)
    return peer, status, payload


def _issuer_organization(certificate: dict[str, object]) -> str:
    """Return the issuer organization name from a decoded peer certificate."""
    issuer = certificate.get('issuer')
    if not isinstance(issuer, tuple):
        return '?'
    for rdn in issuer:
        if not isinstance(rdn, tuple):
            continue
        for attribute in rdn:
            if isinstance(attribute, tuple) and len(attribute) == 2 and attribute[0] == 'organizationName':
                return str(attribute[1])
    return '?'


def request(port: int, cafile: str | None) -> tuple[str, bytes]:
    """Send one settings GET through the proxy and return peer description and raw reply."""
    ctx = ssl.create_default_context(cafile=cafile)
    ctx.minimum_version = ssl.TLSVersion.TLSv1_2
    ctx.set_alpn_protocols(['http/1.1'])
    with socket.create_connection(('127.0.0.1', port), timeout=30) as raw:
        raw.sendall(f'CONNECT {SETTINGS_HOST}:443 HTTP/1.1\r\nHost: {SETTINGS_HOST}:443\r\n\r\n'.encode())
        head = bytearray()
        while not head.endswith(b'\r\n\r\n'):
            chunk = raw.recv(1)
            if not chunk:
                return 'CONNECT closed', b''
            head.extend(chunk)
        with ctx.wrap_socket(raw, server_hostname=SETTINGS_HOST) as tls:
            issuer = _issuer_organization(tls.getpeercert() or {})
            tls.sendall(
                (
                    f'GET {SETTINGS_PATH} HTTP/1.1\r\nHost: {SETTINGS_HOST}\r\n'
                    'Accept-Encoding: identity\r\nConnection: close\r\n\r\n'
                ).encode()
            )
            body = b''
            while chunk := tls.recv(65536):
                body += chunk
            return f'{tls.version()} issuer={issuer!r}', body


async def probe_proxy(report_dir: Path) -> None:
    """Run the real proxy: warmup tunnel first, then armed interception."""
    modifier = CustomFFlagModifier(
        SimpleNamespace(custom_fflags_enabled=False, custom_fflags={}),
        force_ca_flag=True,
    )
    if not modifier.delivers_flags():
        fail('modifier reports nothing to deliver while force_ca_flag is set')
        return
    with tempfile.TemporaryDirectory() as raw_dir:
        work = Path(raw_dir)
        ca, ca_key = generate_ca(work)
        host_certs = {
            host: generate_host_cert(host, ca, ca_key, work) for host in sorted(INTERCEPT_HOSTS)
        }
        default_cert = generate_multi_host_cert('intercept-default', INTERCEPT_HOSTS, ca, ca_key, work)
        proxy = FleasionProxy(
            texture_stripper=cast('object', SimpleNamespace()),
            cache_scraper=cast('object', SimpleNamespace(enabled=False)),
            host_certs=host_certs,
            default_cert=default_cert,
            upstream_endpoints={},
            explicit_proxy=True,
            tls_splice=False,
            intercept_hosts=set(INTERCEPT_HOSTS),
            port=0,
            ca_cert_path=ca,
            ca_key_path=ca_key,
            cert_cache_dir=work,
            custom_fflag_modifier=modifier,
        )
        try:
            await proxy.start()
            record(f'proxy listening on 127.0.0.1:{proxy.port}')

            proxy.set_intercept_excluded_hosts(sorted(INTERCEPT_HOSTS))
            warm_peer, warm_status, warm_body = _split(await asyncio.to_thread(request, proxy.port, None))
            record(f'warmup tunnel: {warm_peer} -> {warm_status} ({len(warm_body)} bytes)')
            # The CDN rotates its public CA (DigiCert, Amazon, ...), so the check is
            # that the tunnel presents somebody else's chain rather than ours
            if 'Fleasion' in warm_peer:
                fail(f'warmup tunnel presented our own chain: {warm_peer}')
            if '200' not in warm_status:
                fail(f'warmup tunnel did not return 200: {warm_status}')
            try:
                warm_settings = json.loads(warm_body).get('applicationSettings', {})
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                fail(f'warmup body was not JSON: {exc}')
            else:
                record(
                    'warmup body upstream value: '
                    f'{EMBEDDED_CA_FLAG}={warm_settings.get(EMBEDDED_CA_FLAG)!r} '
                    '(tunnel is opaque, so it cannot be rewritten)'
                )

            proxy.set_intercept_excluded_hosts([])
            armed_peer, armed_status, armed_body = _split(
                await asyncio.to_thread(request, proxy.port, str(ca))
            )
            record(f'armed intercept: {armed_peer} -> {armed_status} ({len(armed_body)} bytes)')
            (report_dir / 'armed_settings.json').write_bytes(armed_body)
            try:
                payload = json.loads(armed_body)
            except (json.JSONDecodeError, UnicodeDecodeError) as exc:
                fail(f'armed body was not valid JSON: {exc}')
                return
            settings = payload.get('applicationSettings', {})
            delivered = settings.get(EMBEDDED_CA_FLAG)
            record(f'armed settings keys: {len(settings)}; {EMBEDDED_CA_FLAG}={delivered!r}')
            if delivered != 'False':
                fail(f'armed body carried {EMBEDDED_CA_FLAG}={delivered!r}, expected "False"')
            if not modifier.body_carries_signature(
                armed_body, ((EMBEDDED_CA_FLAG, 'False'),)
            ):
                fail('armed body does not satisfy the delivered signature')
        finally:
            await proxy.stop()


def probe_os() -> None:
    """Record the Darwin facts this investigation depended on."""
    record(f'sw_vers: {run(["sw_vers"])}')
    record(f'machine: {platform.machine()}')
    record(f'python: {platform.python_version()}')
    for tool in ('security', 'log', 'codesign', 'otool', 'nm', 'lipo'):
        record(f'{tool}: {shutil.which(tool) or "MISSING"}')
    roots = run(
        ['security', 'find-certificate', '-a', '-p', '/System/Library/Keychains/SystemRootCertificates.keychain']
    )
    record(f'system root certificates: {roots.count("BEGIN CERTIFICATE")}')


def probe_keychain_trust() -> None:
    """Show that ordinary macOS trust accepts our CA, even though the Player ignores it."""
    if not shutil.which('security'):
        record('keychain trust: skipped (no security tool)')
        return
    with tempfile.TemporaryDirectory() as raw_dir:
        work = Path(raw_dir)
        ca, ca_key = generate_ca(work)
        leaf, _key = generate_host_cert(SETTINGS_HOST, ca, ca_key, work)
        installed = run(
            ['sudo', 'security', 'add-trusted-cert', '-d', '-r', 'trustRoot',
             '-k', '/Library/Keychains/System.keychain', str(ca)], timeout=120,
        )
        try:
            verdict = run(
                ['security', 'verify-cert', '-c', str(leaf), '-p', 'ssl', '-s', SETTINGS_HOST],
                timeout=120,
            )
            record(f'keychain trust verdict: {verdict or "accepted"}')
        finally:
            run(['sudo', 'security', 'remove-trusted-cert', '-d', str(ca)], timeout=120)
        if installed:
            record(f'keychain install output: {installed[:400]}')


def _pem_digests(data: bytes) -> set[str]:
    digests: set[str] = set()
    marker = b'-----BEGIN CERTIFICATE-----'
    for block in data.split(marker)[1:]:
        body = block.split(b'-----END CERTIFICATE-----', 1)[0]
        digests.add(hashlib.sha256(b''.join(body.split())).hexdigest())
    return digests


def fetch_client_version() -> dict[str, str]:
    """Return the live MacPlayer version document."""
    conn = http.client.HTTPSConnection(
        SETTINGS_HOST, 443, timeout=30, context=ssl.create_default_context()
    )
    conn.request('GET', VERSION_PATH, headers={'Accept-Encoding': 'identity'})
    response = conn.getresponse()
    payload = json.loads(response.read())
    if not isinstance(payload, dict):
        msg = 'client version document was not an object'
        raise TypeError(msg)
    return {key: str(value) for key, value in payload.items()}


def probe_player(report_dir: Path) -> None:
    """Download the shipping Player and audit its CA wiring with Mach-O tools."""
    try:
        version = fetch_client_version()
    except (OSError, ValueError, KeyError) as exc:
        fail(f'could not read the live client version: {exc}')
        return
    record(f'live MacPlayer version: {version.get("version")} upload={version.get("clientVersionUpload")}')
    upload = version['clientVersionUpload']

    archive = report_dir / 'player.zip'
    try:
        urllib.request.urlretrieve(  # ruff: ignore[suspicious-url-open-usage]
            f'{PLAYER_SETUP_BASE}{upload}-RobloxPlayer.zip', archive
        )
    except OSError as exc:
        fail(f'could not download the Player archive: {exc}')
        return
    record(f'player archive: {archive.stat().st_size} bytes')

    extracted = report_dir / 'player'
    with zipfile.ZipFile(archive) as bundle:
        bundle.extractall(extracted)
    candidates = [path for path in extracted.rglob('RobloxPlayer') if path.is_file()]
    if not candidates:
        fail('RobloxPlayer binary not found in the archive')
        return
    binary = candidates[0]
    record(f'binary: {binary.relative_to(extracted)} ({binary.stat().st_size} bytes)')
    record(f'file: {run(["file", str(binary)])}')
    record(f'codesign: {run(["codesign", "-dv", "--verbose=2", str(binary)])[:600]}')

    data = binary.read_bytes()
    undefined = run(['nm', '-u', str(binary)])
    for symbol in ('SecTrust', 'SecPolicyCreateSSL', 'SSL_CTX_load_verify_locations'):
        record(f'nm -u {symbol}: {undefined.count(symbol)} reference(s)')
    # A bundled BoringSSL defines the symbol instead of importing it, so accept
    # either an undefined symbol or the literal name still present in the image
    if 'SSL_CTX_load_verify_locations' not in undefined and not data.count(
        b'SSL_CTX_load_verify_locations'
    ):
        fail('Player no longer references SSL_CTX_load_verify_locations')
    if 'SecTrust' in undefined:
        record('note: this build does reference SecTrust; re-check the store argument')
    embedded = _pem_digests(data)
    record(f'certificates compiled into the binary: {len(embedded)}')
    bundle_pem = next(extracted.rglob('cacert.pem'), None)
    if bundle_pem is None:
        record('cacert.pem not present beside this binary')
    else:
        on_disk = _pem_digests(bundle_pem.read_bytes())
        record(
            f'cacert.pem certificates: {len(on_disk)}; '
            f'identical to the compiled set: {embedded == on_disk}'
        )
        if embedded != on_disk:
            record(f'only compiled: {len(embedded - on_disk)}; only on disk: {len(on_disk - embedded)}')


def probe_is_blocked_without_flag() -> None:
    """Reproduce the Player's rejection with a public-root client against our leaf."""
    with tempfile.TemporaryDirectory() as raw_dir:
        work = Path(raw_dir)
        ca, ca_key = generate_ca(work)
        cert, key = generate_host_cert(SETTINGS_HOST, ca, ca_key, work)
        server_ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        server_ctx.maximum_version = ssl.TLSVersion.TLSv1_2
        server_ctx.load_cert_chain(cert, key)

        def serve() -> None:
            with socket.socket() as listener:
                listener.bind(('127.0.0.1', 0))
                listener.listen(1)
                port_holder.append(listener.getsockname()[1])
                client, _ = listener.accept()
                try:
                    with server_ctx.wrap_socket(client, server_side=True) as tls:
                        tls.recv(4096)
                except (OSError, ssl.SSLError):
                    pass

        port_holder: list[int] = []
        thread = threading.Thread(target=serve, daemon=True)
        thread.start()
        while not port_holder:
            thread.join(0.01)
        client_ctx = ssl.create_default_context()  # public roots only, like the Player
        try:
            with (
                socket.create_connection(('127.0.0.1', port_holder[0]), timeout=10) as raw,
                client_ctx.wrap_socket(raw, server_hostname=SETTINGS_HOST),
            ):
                fail('a public-root client unexpectedly accepted the interception leaf')
        except ssl.SSLCertVerificationError as exc:
            record(f'public-root client against our leaf: {exc.verify_message}')
        except OSError as exc:
            record(f'public-root client against our leaf: {exc}')


def write_summary() -> None:
    summary_path = os.environ.get('GITHUB_STEP_SUMMARY')
    if not summary_path:
        return
    body = ['## macOS trust probe', '', '```', *REPORT, '```', '']
    if FAILURES:
        body.extend(['### Failures', *(f'- {item}' for item in FAILURES), ''])
    Path(summary_path).write_text('\n'.join(body) + '\n', encoding='utf-8')


def main() -> int:
    report_dir = Path(os.environ.get('PROBE_OUTPUT', 'probe-output'))
    report_dir.mkdir(parents=True, exist_ok=True)
    record(f'platform: {sys.platform}')
    if sys.platform != 'darwin':
        record('not Darwin: the proxy and Player checks still run, the OS checks are skipped')
    else:
        probe_os()
        probe_keychain_trust()
    probe_is_blocked_without_flag()
    asyncio.run(probe_proxy(report_dir))
    if sys.platform == 'darwin':
        probe_player(report_dir)
    (report_dir / 'report.md').write_text('\n'.join(REPORT) + '\n', encoding='utf-8')
    write_summary()
    record(f'verdict: {"FAIL" if FAILURES else "PASS"}')
    return 1 if FAILURES else 0


if __name__ == '__main__':
    raise SystemExit(main())
