# pyright: reportPrivateUsage=false
"""Tests for the macOS launch warmup and settings-host routing decisions."""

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
from fleasion.proxy.server import CUSTOM_FFLAGS_INTERCEPT_HOSTS, INTERCEPT_HOSTS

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


class _StubModifier:
    """The switches that decide whether a ClientSettings rewrite is in play."""

    def __init__(self, *, custom_flags: bool, forced: bool) -> None:
        self.custom_flags = custom_flags
        self.forced_flags_value = forced

    def custom_flags_enabled(self) -> bool:
        return self.custom_flags

    def is_enabled(self) -> bool:
        return self.custom_flags

    def forced_flags(self) -> dict[str, str]:
        if not self.forced_flags_value:
            return {}
        return {'DFFlagHttpUseEmbeddedCaCerts': 'False'}

    def set_force_ca_flag(self, enabled: bool) -> None:
        self.forced_flags_value = bool(enabled)


def _routed_master(
    monkeypatch: pytest.MonkeyPatch, *, custom_flags: bool, forced: bool
) -> tuple[ProxyMaster, _RecordingProxy, _StubModifier]:
    monkeypatch.setattr(master_module, 'IS_MACOS', True)
    monkeypatch.setattr(master_module, 'IS_LINUX', False)
    master, proxy = _master()
    modifier = _StubModifier(custom_flags=custom_flags, forced=forced)
    master.__dict__['custom_fflag_modifier'] = modifier
    return master, proxy, modifier


def test_default_launch_route_tunnels_both_settings_hosts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    master, _proxy, modifier = _routed_master(monkeypatch, custom_flags=False, forced=False)

    excluded = master._apply_clientsettings_launch_route(env_proxy_mode=True)

    assert excluded == set(CUSTOM_FFLAGS_INTERCEPT_HOSTS)
    assert excluded == {'clientsettings.roblox.com', 'clientsettingscdn.roblox.com'}
    # The route's startup set is the one handed to the proxy constructor
    assert master._initial_env_proxy_excluded_hosts() == set(CUSTOM_FFLAGS_INTERCEPT_HOSTS)
    # Nothing is rewritten on a tunnelled route, so the CA flag has nothing to do
    assert modifier.forced_flags_value is False


def test_fflag_enabled_launch_intercepts_both_settings_hosts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    master, _proxy, _modifier = _routed_master(monkeypatch, custom_flags=True, forced=False)

    excluded = master._apply_clientsettings_launch_route(env_proxy_mode=True)

    assert excluded == set()
    assert CUSTOM_FFLAGS_INTERCEPT_HOSTS.isdisjoint(excluded)
    assert master._initial_env_proxy_excluded_hosts() == set()


def test_a_forced_embedded_ca_flag_takes_the_hosts_back(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    master, _proxy, _modifier = _routed_master(monkeypatch, custom_flags=False, forced=True)

    excluded = master._apply_clientsettings_launch_route(env_proxy_mode=True)

    assert excluded == set()
    assert CUSTOM_FFLAGS_INTERCEPT_HOSTS.isdisjoint(excluded)


def test_the_hosts_file_route_does_not_claim_the_tunnel(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    master, _proxy, _modifier = _routed_master(monkeypatch, custom_flags=False, forced=False)

    excluded = master._apply_clientsettings_launch_route(env_proxy_mode=False)

    # Hosts File routing terminates what it routes, so it cannot tunnel the
    # settings hosts and must not report an exclusion it cannot honour
    assert excluded == set()


def test_toggling_custom_fflags_moves_the_settings_hosts(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    master, proxy, modifier = _routed_master(monkeypatch, custom_flags=False, forced=False)
    master.__dict__['_active_env_proxy_mode'] = True

    master._sync_clientsettings_passthrough()
    assert CUSTOM_FFLAGS_INTERCEPT_HOSTS <= proxy.calls[-1]
    assert modifier.forced_flags_value is False

    modifier.custom_flags = True
    master._sync_clientsettings_passthrough()
    assert CUSTOM_FFLAGS_INTERCEPT_HOSTS.isdisjoint(proxy.calls[-1])
    assert modifier.forced_flags_value is True

    modifier.custom_flags = False
    master._sync_clientsettings_passthrough()
    assert CUSTOM_FFLAGS_INTERCEPT_HOSTS <= proxy.calls[-1]
    assert modifier.forced_flags_value is False


def test_a_toggle_during_the_warmup_changes_what_it_restores(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    master, proxy, modifier = _routed_master(monkeypatch, custom_flags=False, forced=False)
    master.__dict__['_active_env_proxy_mode'] = True
    master.__dict__['_env_proxy_intercept_excluded_hosts'] = set(CUSTOM_FFLAGS_INTERCEPT_HOSTS)
    assert master.begin_macos_launch_warmup(5.0) is True

    modifier.custom_flags = True
    master._sync_clientsettings_passthrough()
    master._end_macos_launch_warmup()

    assert CUSTOM_FFLAGS_INTERCEPT_HOSTS.isdisjoint(proxy.calls[-1])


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
