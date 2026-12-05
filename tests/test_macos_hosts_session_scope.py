"""Global macOS Hosts File routing belongs to owned Rosemary sessions only."""

from __future__ import annotations

import threading
from types import SimpleNamespace
from typing import TYPE_CHECKING, cast

import pytest

from fleasion.proxy import master
from fleasion.utils import macos_rosemary_gate

if TYPE_CHECKING:
    from fleasion.config.manager import ConfigManager


class _CountingLock:
    """Stand-in for the arm lock that records how often it was entered"""

    def __init__(self) -> None:
        self.inner = threading.RLock()
        self.entries = 0

    def __enter__(self) -> _CountingLock:
        self.entries += 1
        self.inner.acquire()
        return self

    def __exit__(self, *_exc_info: object) -> None:
        self.inner.release()


class _FakeThread:
    def __init__(self, **_kwargs: object) -> None:
        self.started = False

    def start(self) -> None:
        self.started = True

    def is_alive(self) -> bool:
        return False


@pytest.mark.parametrize('hosts', [True, False])
def test_proxy_starts_hosts_only_when_managed_guest_is_armed(
    monkeypatch: pytest.MonkeyPatch, hosts: bool
) -> None:
    monkeypatch.setattr(master, 'IS_MACOS', True)
    monkeypatch.setattr(macos_rosemary_gate, 'MACOS_ROSEMARY_AVAILABLE', True)
    monkeypatch.setattr(master.threading, 'Thread', _FakeThread)
    proxy = master.ProxyMaster.__new__(master.ProxyMaster)
    proxy.config_manager = cast('ConfigManager', SimpleNamespace(
        macos_rosemary_enabled=True, proxy_mode='hosts' if hosts else 'env'
    ))
    proxy._lock = threading.Lock()  # pyright: ignore[reportPrivateUsage]
    proxy._thread = None  # pyright: ignore[reportPrivateUsage]
    proxy._running = False  # pyright: ignore[reportPrivateUsage]
    proxy._env_proxy_ready = threading.Event()  # pyright: ignore[reportPrivateUsage]
    proxy._hosts_proxy_ready = threading.Event()  # pyright: ignore[reportPrivateUsage]
    proxy._macos_managed_hosts_armed = False  # pyright: ignore[reportPrivateUsage]
    proxy._macos_managed_hosts_generation = 0  # pyright: ignore[reportPrivateUsage]
    proxy._macos_managed_hosts_lock = threading.RLock()  # pyright: ignore[reportPrivateUsage]

    proxy.start()
    assert (proxy._thread is None) is hosts  # pyright: ignore[reportPrivateUsage]
    if hosts:
        generation = proxy.start_for_macos_managed_rosemary()
        assert generation == 1
        assert proxy._thread is not None  # pyright: ignore[reportPrivateUsage]
        assert proxy._macos_managed_hosts_armed  # pyright: ignore[reportPrivateUsage]
        cleaned: list[bool] = []
        monkeypatch.setattr(proxy, 'stop', lambda: cleaned.append(True))
        proxy.release_macos_managed_rosemary_hosts(generation - 1)
        assert not cleaned
        proxy.release_macos_managed_rosemary_hosts(generation)
        assert cleaned == [True]
        assert not proxy._macos_managed_hosts_armed  # pyright: ignore[reportPrivateUsage]
        proxy.release_macos_managed_rosemary_hosts(generation)
        assert cleaned == [True]
        proxy.config_manager.proxy_mode = 'env'
        proxy.release_macos_managed_rosemary_hosts(generation)
        assert cleaned == [True]


def _disarmed_proxy_harness(
    monkeypatch: pytest.MonkeyPatch,
) -> tuple[master.ProxyMaster, _CountingLock]:
    """Build an armed macOS proxy that can run stop() without a listener"""
    monkeypatch.setattr(master, 'IS_MACOS', True)
    proxy = master.ProxyMaster.__new__(master.ProxyMaster)
    lock = _CountingLock()
    proxy._lock = threading.Lock()  # pyright: ignore[reportPrivateUsage]
    proxy._thread = None  # pyright: ignore[reportPrivateUsage]
    proxy._running = False  # pyright: ignore[reportPrivateUsage]
    proxy._env_proxy_ready = threading.Event()  # pyright: ignore[reportPrivateUsage]
    proxy._hosts_proxy_ready = threading.Event()  # pyright: ignore[reportPrivateUsage]
    proxy._macos_managed_hosts_armed = True  # pyright: ignore[reportPrivateUsage]
    proxy._macos_managed_hosts_generation = 4  # pyright: ignore[reportPrivateUsage]
    proxy._macos_managed_hosts_lock = cast(  # pyright: ignore[reportPrivateUsage]
        'threading.RLock', lock
    )
    proxy._sober_fflag_timer_stop = None  # pyright: ignore[reportPrivateUsage]
    proxy._sober_fflag_timer_thread = None  # pyright: ignore[reportPrivateUsage]
    monkeypatch.setattr(proxy, '_cleanup_linux_client_proxy_state', lambda: None)
    return proxy, lock


def test_stop_disarms_managed_hosts_under_the_arm_lock(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    # 827d2d1 stops the proxy from the managed launch worker when Proxy
    # Features is off, so stop() races the guest's own release
    proxy, lock = _disarmed_proxy_harness(monkeypatch)
    proxy.stop()
    assert lock.entries >= 1
    assert not proxy._macos_managed_hosts_armed  # pyright: ignore[reportPrivateUsage]
    assert proxy._macos_managed_hosts_generation == 5  # pyright: ignore[reportPrivateUsage]


def test_stop_invalidates_a_release_already_in_flight(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    proxy, _lock = _disarmed_proxy_harness(monkeypatch)
    proxy.stop()
    generation_after_stop = proxy._macos_managed_hosts_generation  # pyright: ignore[reportPrivateUsage]
    stopped: list[bool] = []
    monkeypatch.setattr(proxy, 'stop', lambda: stopped.append(True))

    proxy.release_macos_managed_rosemary_hosts(4)

    assert not stopped
    assert not proxy._macos_managed_hosts_armed  # pyright: ignore[reportPrivateUsage]
    assert proxy._macos_managed_hosts_generation == generation_after_stop  # pyright: ignore[reportPrivateUsage]
