"""The collector reads the Player's own evidence and states only what it supports."""

from __future__ import annotations

import importlib.util
import json
from pathlib import Path
from types import ModuleType

import pytest

SCRIPT = Path(__file__).resolve().parents[1] / 'scripts/collect_player_evidence.py'


def _load() -> ModuleType:
    spec = importlib.util.spec_from_file_location('collect_player_evidence', SCRIPT)
    assert spec is not None and spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


forensics = _load()

# The five lines the campaign already has from the captured session, verbatim
BASELINE = """\
2026-12-04T23:51:06.703Z,0.703,ce14b,6,Warning [FLog::Output] settingsUrl: https://clientsettingscdn.roblox.com/v2/settings-compressed/application/MacDesktopClient/a2efd575.dcz
2026-12-04T23:51:06.764Z,0.764,ce14b,6,Error [FLog::Error] fetch flag exception: HttpError: TlsVerificationFail
2026-12-04T23:51:06.764Z,0.764,ce14b,6,Error [FLog::UpdateController] Failed to access version URL https://clientsettingscdn.roblox.com/v2/client-version/MacPlayer, Http status code: 0
2026-12-04T23:51:06.769Z,0.769,ce14b,6,Error [FLog::Error] fetch flag exception: HttpError: TlsVerificationFail
2026-12-04T23:51:10.198Z,4.198,ce14b,6,Warning [FLog::Output] TelemetryBatchManager: pending request not found
"""


def _write(path: Path, text: str) -> Path:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(text, encoding='utf-8')
    return path


def test_the_captured_session_shows_the_tls_failure_and_no_logged_exit(tmp_path: Path) -> None:
    """The real excerpt names TLS verification and nothing that ends the process."""
    log = forensics.parse_player_log(_write(tmp_path / 'Player_ce14b_last.log', BASELINE))

    assert log.first_elapsed == pytest.approx(0.703)
    assert log.last_elapsed == pytest.approx(4.198)
    assert len(log.markers['tls']) == 2
    assert len(log.markers['http']) == 4
    assert log.faults == []
    assert 'shutdown' not in log.markers

    verdict, explanation = forensics.classify([log], [])
    assert verdict == 'no-fault-recorded'
    assert 'ends at 4.198 s' in explanation


def test_an_assertion_in_the_log_is_reported_as_a_fault(tmp_path: Path) -> None:
    """A fault marker outranks the absence of a shutdown line."""
    text = BASELINE + '2026-12-04T23:51:11.000Z,5.000,ce14b,6,Error RBXASSERT failed: 0\n'
    log = forensics.parse_player_log(_write(tmp_path / 'assert.log', text))

    verdict, explanation = forensics.classify([log], [])
    assert verdict == 'fault-marker'
    assert 'assertion' in explanation


def test_a_logged_shutdown_is_a_clean_exit(tmp_path: Path) -> None:
    """A shutdown line with no fault marker is reported as clean."""
    text = BASELINE + '2026-12-04T23:51:11.200Z,5.200,ce14b,6,Info Shutting down\n'
    log = forensics.parse_player_log(_write(tmp_path / 'clean.log', text))

    assert forensics.classify([log], [])[0] == 'clean-shutdown'


def test_an_ips_report_names_the_signal(tmp_path: Path) -> None:
    """Both JSON documents of a macOS .ips are read for exception and signal."""
    header = json.dumps({'app_name': 'RobloxPlayer', 'timestamp': '2026-12-04 23:51:11'})
    body = json.dumps(
        {
            'procName': 'RobloxPlayer',
            'exception': {'type': 'EXC_CRASH', 'signal': 'SIGABRT', 'codes': '0x0'},
            'termination': {'namespace': 'SIGNAL', 'indicator': 'Abort trap: 6'},
            'asi': {'libsystem_c.dylib': ['abort() called']},
        }
    )
    report = forensics.parse_crash_report(_write(tmp_path / 'RobloxPlayer-1.ips', header + '\n' + body))

    assert report.process == 'RobloxPlayer'
    assert 'EXC_CRASH' in report.exception
    assert report.signal == 'SIGABRT'
    assert report.termination == 'Abort trap: 6'

    verdict, explanation = forensics.classify([], [report])
    assert verdict == 'crash-report'
    assert 'RobloxPlayer-1.ips' in explanation


def test_collect_copies_the_session_files_and_writes_a_zip(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """One command gathers the log, the manifest and a shareable archive."""
    logs = tmp_path / 'Roblox'
    crashes = tmp_path / 'DiagnosticReports'
    fleasion = tmp_path / 'FleasionNT' / 'logs'
    log = _write(logs / '0.749.0.7491426_20261204T235106Z_Player_ce14b_last.log', BASELINE)
    _write(fleasion / 'fleasion.log', '2026-12-04 23:51:07 [Proxy] Stopping proxy...\n')
    crashes.mkdir(parents=True)
    monkeypatch.setattr(forensics, 'PLAYER_LOG_ROOT', logs)
    monkeypatch.setattr(forensics, 'CRASH_ROOTS', (crashes,))
    monkeypatch.setattr(forensics, 'FLEASION_LOG_ROOTS', (fleasion,))
    monkeypatch.setattr(forensics, '_system_log', lambda stamp, output: output.write_text('stub\n'))
    output = tmp_path / 'evidence'

    code = forensics.main(['collect', '--session', '20261204T235106Z', '--output', str(output)])

    assert code == 0
    assert (output / 'roblox-logs' / log.name).is_file()
    assert (output / 'fleasion' / 'fleasion.log').is_file()
    summary = json.loads((output / 'analysis.json').read_text(encoding='utf-8'))
    assert summary['verdict'] == 'no-fault-recorded'
    assert all(item['sha256'] for item in summary['files'] if item['path'].endswith('.log'))
    assert output.with_suffix('.zip').is_file()
    assert 'VERDICT: no-fault-recorded' in (output / 'report.txt').read_text(encoding='utf-8')
    capsys.readouterr()
