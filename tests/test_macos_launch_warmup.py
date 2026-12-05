"""Tests for the opt-in macOS launch warmup passthrough window."""

from __future__ import annotations

import threading
import time
from typing import TYPE_CHECKING

import pytest

from fleasion.proxy import master as master_module
from fleasion.proxy.master import (
    MACOS_LAUNCH_WARMUP_ENV,
    ProxyMaster,
    macos_launch_warmup_seconds,
)
from fleasion.proxy.server import INTERCEPT_HOSTS

if TYPE_CHECKING:
    from collections.abc import Iterable


class _RecordingProxy:
    def __init__(self) -> None:
        self.calls: list[frozenset[str]] = []

    def set_intercept_excluded_hosts(self, hosts: Iterable[str]) -> None:
        self.calls.append(frozenset(hosts))


def _master(excluded: set[str] | None = None) -> tuple[ProxyMaster, _RecordingProxy]:
    proxy = _RecordingProxy()
    master = object.__new__(ProxyMaster)
    master.__dict__.update(
        {
            '_proxy': proxy,
            '_env_proxy_intercept_excluded_hosts': set(excluded or ()),
            '_macos_launch_warmup_lock': threading.Lock(),
            '_macos_launch_warmup_timer': None,
            '_macos_launch_warmup_deadline': 0.0,
            '_macos_launch_warmup_saved_excluded': None,
        }
    )
    return master, proxy


@pytest.mark.parametrize(
    ('raw', 'expected'),
    [
        (None, 30.0),
        ('', 30.0),
        ('8', 8.0),
        (' 2.5 ', 2.5),
        ('nope', 30.0),
        ('-4', 0.0),
        ('999', 600.0),
    ],
)
def test_warmup_seconds_come_from_the_environment(
    monkeypatch: pytest.MonkeyPatch, raw: str | None, expected: float
) -> None:
    if raw is None:
        monkeypatch.delenv(MACOS_LAUNCH_WARMUP_ENV, raising=False)
    else:
        monkeypatch.setenv(MACOS_LAUNCH_WARMUP_ENV, raw)

    assert macos_launch_warmup_seconds() == expected


def test_warmup_excludes_every_intercepted_host_then_restores(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setattr(master_module, 'IS_MACOS', True)
    master, proxy = _master({'already-excluded.test'})

    assert master.begin_macos_launch_warmup(5.0) is True
    armed = proxy.calls[-1]
    assert armed == frozenset({'already-excluded.test'}) | INTERCEPT_HOSTS
    assert master.macos_launch_warmup_remaining() > 0.0

    master._end_macos_launch_warmup()

    assert proxy.calls[-1] == frozenset({'already-excluded.test'})
    assert master.macos_launch_warmup_remaining() == 0.0


def test_warmup_is_refused_off_macos(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(master_module, 'IS_MACOS', False)
    master, proxy = _master()

    assert master.begin_macos_launch_warmup(5.0) is False
    assert proxy.calls == []


def test_warmup_is_refused_for_a_zero_window(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(master_module, 'IS_MACOS', True)
    master, proxy = _master()

    assert master.begin_macos_launch_warmup(0.0) is False
    assert proxy.calls == []


def test_rearming_keeps_the_original_exclusions(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(master_module, 'IS_MACOS', True)
    master, proxy = _master({'already-excluded.test'})

    assert master.begin_macos_launch_warmup(5.0) is True
    assert master.begin_macos_launch_warmup(5.0) is True
    master._end_macos_launch_warmup()

    # The second arm must not save its own warmup set as the baseline
    assert proxy.calls[-1] == frozenset({'already-excluded.test'})


def test_the_timer_restores_interception(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(master_module, 'IS_MACOS', True)
    master, proxy = _master()

    assert master.begin_macos_launch_warmup(0.05) is True
    assert INTERCEPT_HOSTS <= proxy.calls[-1]

    # The remaining time reaches zero as soon as the deadline passes, which can
    # be just before the timer thread runs, so wait for the restore itself
    deadline = time.monotonic() + 5.0
    while proxy.calls[-1] != frozenset() and time.monotonic() < deadline:
        time.sleep(0.01)

    assert proxy.calls[-1] == frozenset()
    assert master.macos_launch_warmup_remaining() == 0.0
