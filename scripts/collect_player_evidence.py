"""Read Roblox's own evidence for one macOS Player session.

The Player writes its log, macOS writes crash reports, and Fleasion writes its
proxy log.  This script copies those files, adds the system's view of the
process around the session, and states what they do and do not say about the
exit.  It never launches the Player and never edits a file the Player reads.

Run it on the Mac that saw the session:

    python3 scripts/collect_player_evidence.py collect --session 20261204T235106Z

The report, a machine-readable summary and a zip land in
``player-evidence-<session>/``.  ``analyze`` reads one or more logs directly:

    python3 scripts/collect_player_evidence.py analyze ~/Library/Logs/Roblox/*.log
"""

from __future__ import annotations

import argparse
import hashlib
import json
import operator
import platform
import re
import shutil
import subprocess
import sys
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timedelta
from pathlib import Path
from typing import TYPE_CHECKING
from zoneinfo import ZoneInfo

if TYPE_CHECKING:
    from collections.abc import Sequence

HOME = Path.home()
UTC = ZoneInfo('UTC')
PLAYER_LOG_ROOT = HOME / 'Library/Logs/Roblox'
CRASH_ROOTS = (
    HOME / 'Library/Logs/DiagnosticReports',
    Path('/Library/Logs/DiagnosticReports'),
)
FLEASION_LOG_ROOTS = (
    HOME / 'Library/Application Support/FleasionNT/logs',
    HOME / 'Library/Application Support/Fleasion/logs',
    HOME / 'Library/Logs',
    Path('/Library/Logs'),
)
SESSION_STAMP_FORMAT = '%Y%m%dT%H%M%SZ'
CLOCK = re.compile(r'^(?P<day>\d{4}-\d{2}-\d{2})[ T](?P<clock>\d{2}:\d{2}:\d{2}(?:\.\d+)?)')
ELAPSED = re.compile(r',(?P<elapsed>\d+(?:\.\d+)?),')
# What a Player log can say about why a process ended.  The absence of every
# fault marker in a log that also has no shutdown line is itself a finding
MARKERS: dict[str, tuple[str, ...]] = {
    'assertion': ('assertion failed', 'Assertion failed', 'RBXASSERT', 'assert('),
    'exception': (
        'unhandled exception',
        'Unhandled exception',
        'uncaught exception',
        'NSException',
        'EXC_BAD_ACCESS',
        'EXC_CRASH',
        'terminating with uncaught',
    ),
    'watchdog': ('watchdog', 'Watchdog', 'hang detected', 'deadlock', 'timed out waiting'),
    'signal': (
        'SIGABRT',
        'SIGSEGV',
        'SIGBUS',
        'SIGKILL',
        'signal 6',
        'signal 11',
        'Abort trap',
    ),
    'hyperion': (
        'Hyperion',
        'Byfron',
        'bootstrapper',
        'integrity check failed',
        'code signature',
        'code-sign',
    ),
    'shutdown': (
        'Shutting down',
        'shutdown complete',
        'Shutdown complete',
        'applicationWillTerminate',
        'clean shutdown',
        'Exiting process',
    ),
    'tls': (
        'TlsVerificationFail',
        'RbxTransportTls',
        'Loading trusted CA certificate',
        'Failed to get certs path',
        'SSL_CTX',
        'certificate',
    ),
    'http': (
        'HttpError',
        'Http status code',
        'fetch flag exception',
        'settingsUrl',
        'versionQueryUrl',
        'error:11',
    ),
    'auth': ('401', '403', 'not authorized', 'Unauthorized', 'authentication'),
}
TAIL_LINES = 20
SAMPLE_LINES = 3


@dataclass
class PlayerLog:
    """One Player log, with the parts that bear on an exit already grouped."""

    path: str
    lines: list[str] = field(default_factory=list)
    first_line: str = ''
    last_line: str = ''
    first_elapsed: float | None = None
    last_elapsed: float | None = None
    markers: dict[str, list[str]] = field(default_factory=dict)

    @property
    def faults(self) -> list[str]:
        """Return the marker groups that describe a fault, not a normal fetch."""
        return [
            name
            for name in ('assertion', 'exception', 'watchdog', 'signal', 'hyperion')
            if self.markers.get(name)
        ]


@dataclass
class CrashReport:
    """One macOS crash report, reduced to the fields that name a cause."""

    path: str
    kind: str = ''
    exception: str = ''
    termination: str = ''
    signal: str = ''
    process: str = ''
    detail: str = ''


def seconds_of(clock: str) -> float:
    """Return seconds since midnight for a Player log time of day."""
    hours, minutes, rest = clock.split(':')
    return int(hours) * 3600 + int(minutes) * 60 + float(rest)


def parse_player_log(path: Path) -> PlayerLog:
    """Read a Player log and count every marker group that appears in it."""
    log = PlayerLog(path=str(path))
    try:
        text = path.read_text(encoding='utf-8', errors='replace')
    except OSError as exc:
        log.lines = [f'<unreadable: {exc}>']
        return log
    log.lines = text.splitlines()
    for line in log.lines:
        clock = CLOCK.match(line)
        if clock:
            elapsed = ELAPSED.search(line)
            value = float(elapsed.group('elapsed')) if elapsed else None
            if not log.first_line:
                log.first_line = line
                log.first_elapsed = value
            log.last_line = line
            if value is not None:
                log.last_elapsed = value
        for name, tokens in MARKERS.items():
            if any(token in line for token in tokens):
                log.markers.setdefault(name, []).append(line)
    return log


def _stack_of(report: dict[str, object]) -> str:
    """Return the exception summary from either .ips JSON document shape."""
    parts: list[str] = []
    exception = report.get('exception')
    if isinstance(exception, dict):
        parts.extend(
            f'{key}={value}'
            for key, value in exception.items()
            if value not in (None, '', [])
        )
    termination = report.get('termination')
    if isinstance(termination, dict):
        parts.extend(
            f'{key}={value}'
            for key, value in termination.items()
            if value not in (None, '', [])
        )
    asi = report.get('asi')
    if isinstance(asi, dict):
        parts.extend(f'{key}={value}' for key, value in asi.items() if value)
    return '; '.join(parts)


def parse_crash_report(path: Path) -> CrashReport:
    """Read a macOS .ips report, tolerating its two concatenated JSON objects."""
    report = CrashReport(path=str(path), kind=path.suffix.lstrip('.') or 'text')
    try:
        text = path.read_text(encoding='utf-8', errors='replace')
    except OSError as exc:
        report.detail = f'unreadable: {exc}'
        return report
    body = text.partition('\n')[2] if path.suffix == '.ips' else text
    payload: object = None
    for candidate in (body, text):
        try:
            payload = json.loads(candidate)
        except ValueError:
            continue
        break
    if not isinstance(payload, dict):
        report.detail = 'not JSON; matched on the file name'
        report.exception = text.splitlines()[0][:200] if text else ''
        return report
    report.process = str(payload.get('procName') or payload.get('process') or '')
    exception = payload.get('exception')
    if isinstance(exception, dict):
        report.exception = str(exception.get('type') or '')
        report.signal = str(exception.get('signal') or '')
    termination = payload.get('termination')
    if isinstance(termination, dict):
        report.termination = str(
            termination.get('reason') or termination.get('indicator') or ''
        )
    report.detail = _stack_of(payload)
    return report


def classify(logs: Sequence[PlayerLog], crashes: Sequence[CrashReport]) -> tuple[str, str]:
    """Return ``(verdict, explanation)`` for a session's evidence.

    The verdict names only what the files support: a crash report, a fault
    marker, a logged shutdown, or the absence of all three.
    """
    if crashes:
        names = ', '.join(report.path.rsplit('/', 1)[-1] for report in crashes)
        detail = '; '.join(report.detail for report in crashes if report.detail)
        return 'crash-report', f'macOS recorded {names} ({detail or "no detail"})'
    with_lines = [log for log in logs if log.lines]
    if not with_lines:
        return 'no-log', 'no readable Player log was supplied'
    faults = sorted({fault for log in with_lines for fault in log.faults})
    if faults:
        return 'fault-marker', f'Player log names {", ".join(faults)}'
    if any(log.markers.get('shutdown') for log in with_lines):
        return 'clean-shutdown', 'Player log carries a shutdown line and no fault marker'
    last = max(with_lines, key=lambda log: log.last_elapsed or 0.0)
    span = (
        f'the log ends at {last.last_elapsed:.3f} s of process time'
        if last.last_elapsed is not None
        else 'the log carries no elapsed timestamp'
    )
    return (
        'no-fault-recorded',
        (
            'no crash report, no assertion/exception/watchdog/signal marker and no '
            f'shutdown line; {span}. The exit itself is not logged in this file'
        ),
    )


def timeline(logs: Sequence[PlayerLog], limit: int = 60) -> list[str]:
    """Return the last events of every supplied log, merged by time of day."""
    entries: list[tuple[float, str, str]] = []
    for log in logs:
        for line in log.lines:
            clock = CLOCK.match(line)
            if clock:
                entries.append((seconds_of(clock.group('clock')), Path(log.path).name, line))
    entries.sort(key=operator.itemgetter(0, 1))
    return [f'{name}: {line}' for _, name, line in entries[-limit:]]


def report_text(logs: Sequence[PlayerLog], crashes: Sequence[CrashReport]) -> str:
    """Render the human report: verdict, markers, TLS lines and the tail."""
    verdict, explanation = classify(logs, crashes)
    out: list[str] = [f'VERDICT: {verdict}', explanation, '']
    for log in logs:
        out.append(f'--- {log.path} ({len(log.lines)} lines) ---')
        if log.first_line:
            out.append(f'first: {log.first_line[:400]}')
        if log.last_line:
            out.append(f'last:  {log.last_line[:400]}')
        if log.last_elapsed is not None:
            out.append(f'last elapsed: {log.last_elapsed:.3f} s')
        for name in MARKERS:
            found = log.markers.get(name) or []
            if not found:
                continue
            out.append(f'{name}: {len(found)} line(s)')
            out.extend(f'  * {line[:400]}' for line in found[:SAMPLE_LINES])
        out.append('tail:')
        out.extend(f'  | {line[:400]}' for line in log.lines[-TAIL_LINES:])
        out.append('')
    for report in crashes:
        out.extend(
            (
                f'--- crash report {report.path} ---',
                (
                    f'process: {report.process or "?"}; '
                    f'exception: {report.exception or "?"}; '
                    f'termination: {report.termination or "?"}; '
                    f'signal: {report.signal or "?"}'
                ),
            )
        )
        if report.detail:
            out.append(f'detail: {report.detail[:1000]}')
        out.append('')
    events = timeline(logs)
    if events:
        out.append('--- last 60 events across the supplied logs ---')
        out.extend(events)
    return '\n'.join(out)


def _crash_candidates(stamp: str) -> list[Path]:
    """Return crash reports for the Player near the session's timestamp."""
    try:
        moment = datetime.strptime(stamp, SESSION_STAMP_FORMAT).replace(tzinfo=UTC)
    except ValueError:
        moment = datetime.now(UTC)
    window = timedelta(hours=6)
    found: list[Path] = []
    for root in CRASH_ROOTS:
        if not root.is_dir():
            continue
        paths = [path for path in root.glob('*') if path.is_file()]
        retired = root / 'Retired'
        if retired.is_dir():
            paths.extend(path for path in retired.glob('*') if path.is_file())
        for path in paths:
            if 'roblox' not in path.name.casefold():
                continue
            try:
                touched = datetime.fromtimestamp(path.stat().st_mtime, tz=UTC)
            except OSError:
                continue
            if abs(touched - moment) <= window:
                found.append(path)
    return sorted(set(found))


def _copy(source: Path, destination: Path) -> Path:
    destination.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy2(source, destination)
    return destination


def _sha256(path: Path) -> str:
    digest = hashlib.sha256()
    with path.open('rb') as handle:
        for block in iter(lambda: handle.read(1 << 20), b''):
            digest.update(block)
    return digest.hexdigest()


def _system_log(stamp: str, destination: Path) -> None:
    """Ask the unified log what the Player process did around the session."""
    try:
        moment = datetime.strptime(stamp, SESSION_STAMP_FORMAT).replace(tzinfo=UTC)
    except ValueError:
        destination.write_text('session stamp is not YYYYMMDDThhmmssZ\n', encoding='utf-8')
        return
    local = moment.astimezone()
    start = (local - timedelta(seconds=30)).strftime('%Y-%m-%d %H:%M:%S')
    end = (local + timedelta(minutes=5)).strftime('%Y-%m-%d %H:%M:%S')
    command = [
        'log',
        'show',
        '--style',
        'compact',
        '--start',
        start,
        '--end',
        end,
        '--predicate',
        'process == "RobloxPlayer"',
    ]
    try:
        completed = subprocess.run(
            command, capture_output=True, text=True, timeout=180, check=False
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        destination.write_text(
            f'log show unavailable: {type(exc).__name__}: {exc}\n', encoding='utf-8'
        )
        return
    destination.write_text(
        f'$ {" ".join(command)}\nexit={completed.returncode}\n'
        + (completed.stdout or '')
        + (completed.stderr or ''),
        encoding='utf-8',
    )


def collect(arguments: argparse.Namespace) -> int:
    """Copy the session's evidence, analyze it and write a zip."""
    stamp = arguments.session
    output = Path(arguments.output or f'player-evidence-{stamp}').expanduser()
    output.mkdir(parents=True, exist_ok=True)

    logs: list[Path] = []
    if arguments.log:
        logs = [Path(item).expanduser() for item in arguments.log]
    elif PLAYER_LOG_ROOT.is_dir():
        logs = [
            path
            for path in PLAYER_LOG_ROOT.glob('*')
            if path.is_file() and stamp in path.name
        ]
    copied = [_copy(path, output / 'roblox-logs' / path.name) for path in logs]

    crashes = (
        [Path(item).expanduser() for item in arguments.crash]
        if arguments.crash
        else _crash_candidates(stamp)
    )
    copied.extend(_copy(path, output / 'crash-reports' / path.name) for path in crashes)

    for root in FLEASION_LOG_ROOTS:
        if not root.is_dir():
            continue
        copied.extend(
            _copy(path, output / 'fleasion' / path.name)
            for path in root.glob('*')
            if path.is_file()
            and 'fleasion' in path.name.casefold()
            and path.stat().st_size
        )

    harness = Path(arguments.harness_output).expanduser() if arguments.harness_output else None
    if harness is not None and harness.is_dir():
        copied.extend(
            _copy(path, output / 'harness' / path.relative_to(harness))
            for path in harness.rglob('*')
            if path.is_file() and path.suffix in {'.json', '.log', '.txt'}
        )

    _system_log(stamp, output / 'system-log.txt')
    copied.append(output / 'system-log.txt')

    parsed_logs = [parse_player_log(path) for path in logs]
    parsed_crashes = [parse_crash_report(path) for path in crashes]
    verdict, explanation = classify(parsed_logs, parsed_crashes)
    report = report_text(parsed_logs, parsed_crashes)
    (output / 'report.txt').write_text(
        '\n'.join(
            [
                f'host: {platform.node()} ({platform.platform()})',
                f'session: {stamp}',
                f'player logs: {[str(path) for path in logs] or "none found"}',
                f'crash reports: {[str(path) for path in crashes] or "none found"}',
                '',
                report,
            ]
        )
        + '\n',
        encoding='utf-8',
    )
    manifest = {
        'session': stamp,
        'verdict': verdict,
        'explanation': explanation,
        'files': [
            {'path': str(path), 'bytes': path.stat().st_size, 'sha256': _sha256(path)}
            for path in copied
            if path.is_file()
        ],
    }
    (output / 'analysis.json').write_text(
        json.dumps(manifest, indent=2) + '\n', encoding='utf-8'
    )
    archive = output.with_suffix('.zip')
    with zipfile.ZipFile(archive, 'w', zipfile.ZIP_DEFLATED) as bundle:
        for path in output.rglob('*'):
            if path.is_file():
                bundle.write(path, path.relative_to(output))
    print(report)
    print(f'\nverdict: {verdict} ({explanation})')
    print(f'wrote: {output} and {archive}')
    return 0


def analyze(arguments: argparse.Namespace) -> int:
    """Analyze logs and crash reports that are already on this machine."""
    logs: list[PlayerLog] = []
    crashes: list[CrashReport] = []
    for item in arguments.paths:
        path = Path(item).expanduser()
        targets = sorted(path.rglob('*')) if path.is_dir() else [path]
        for target in targets:
            if not target.is_file():
                continue
            name = target.name.casefold()
            if target.suffix == '.ips' or name.endswith('.crash'):
                crashes.append(parse_crash_report(target))
            elif target.suffix == '.log' or '_player_' in name:
                logs.append(parse_player_log(target))
    print(report_text(logs, crashes))
    verdict, explanation = classify(logs, crashes)
    print(f'\nverdict: {verdict} ({explanation})')
    return 0 if verdict != 'no-log' else 1


def main(argv: Sequence[str] | None = None) -> int:
    """Parse the command line and run the requested mode."""
    parser = argparse.ArgumentParser(description=__doc__)
    subparsers = parser.add_subparsers(dest='command', required=True)

    collector = subparsers.add_parser('collect', help='copy and analyze one session')
    collector.add_argument('--session', required=True, help='e.g. 20261204T235106Z')
    collector.add_argument('--log', action='append', help='explicit Player log path')
    collector.add_argument('--crash', action='append', help='explicit crash report path')
    collector.add_argument('--harness-output', help='a player-output/ directory to include')
    collector.add_argument('--output', help='destination directory')
    collector.set_defaults(func=collect)

    reader = subparsers.add_parser('analyze', help='analyze existing files')
    reader.add_argument('paths', nargs='+', help='logs, .ips reports or directories')
    reader.set_defaults(func=analyze)

    arguments = parser.parse_args(argv)
    return int(arguments.func(arguments))


if __name__ == '__main__':
    sys.exit(main())
