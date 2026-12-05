"""Roblox browser-to-Player ticket handling uses synthetic credentials only."""

from __future__ import annotations

from typing import cast

import pytest
import requests

from fleasion.utils import roblox_client_ticket as ticket


def test_client_ticket_csrf_negotiation(monkeypatch: pytest.MonkeyPatch) -> None:

    class Response:
        def __init__(self, status: int, headers: dict[str, str]) -> None:
            self.status_code = status
            self.headers = headers

    def post(_url: str, *, headers: dict[str, str], json: dict[str, object], timeout: int) -> Response:
        assert json == {}
        assert timeout == 10
        assert headers['Cookie'] == '.ROBLOSECURITY=synthetic-cookie'
        copy = headers.copy()
        headers_list.append(copy)
        return Response(403, {'x-csrf-token': 'synthetic-csrf'}) if len(headers_list) == 1 else Response(200, {'rbx-authentication-ticket': 'synthetic-ticket'})

    headers_list: list[dict[str, str]] = []
    monkeypatch.setattr(ticket.requests, 'post', post)
    assert ticket.get_auth_ticket('synthetic-cookie') == 'synthetic-ticket'
    assert len(headers_list) == 2
    assert 'X-CSRF-TOKEN' not in headers_list[0]
    assert headers_list[1]['X-CSRF-TOKEN'] == 'synthetic-csrf'


def test_client_ticket_does_not_succeed_without_an_authentication_ticket(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def post(_url: str, *, headers: dict[str, str], json: dict[str, object], timeout: int) -> requests.Response:
        class Response:
            status_code = 200
            headers: dict[str, str] = {}

        return cast('requests.Response', Response())

    monkeypatch.setattr(ticket.requests, 'post', post)
    assert ticket.get_auth_ticket('synthetic-cookie') is None
    assert ticket.get_auth_ticket('') is None


def test_client_app_uri_matches_existing_account_launcher() -> None:
    from fleasion.gui.rando_stuff_tab import _build_auth_ticket_app_uri  # pyright: ignore[reportPrivateUsage]

    assert ticket.build_auth_ticket_app_uri('synthetic-ticket', launch_time_ms=12345) == (
        _build_auth_ticket_app_uri('synthetic-ticket', launch_time_ms=12345)
    )
    encoded = _build_auth_ticket_app_uri('one+use/ti+cket=1', launch_time_ms=12345)
    assert encoded == ticket.build_auth_ticket_app_uri('one+use/ti+cket=1', launch_time_ms=12345)
    assert 'gameinfo:one%2Buse%2Fti%2Bcket%3D1' in encoded


def test_build_client_app_launch_uri() -> None:
    assert ticket.build_auth_ticket_app_uri('one-use-ticket', launch_time_ms=12345) == (
        'roblox-player:1+launchmode:app+gameinfo:one-use-ticket+launchtime:12345+'
        'robloxLocale:en_us+gameLocale:en_us+channel:+LaunchExp:InApp'
    )


def test_ticket_plus_is_percent_encoded_in_gameinfo() -> None:
    from urllib.parse import unquote

    uri = ticket.build_auth_ticket_app_uri('one+use/ti+cket=1', launch_time_ms=12345)
    assert uri == (
        'roblox-player:1+launchmode:app+gameinfo:one%2Buse%2Fti%2Bcket%3D1+launchtime:12345+'
        'robloxLocale:en_us+gameLocale:en_us+channel:+LaunchExp:InApp'
    )
    fields = uri.split('+')
    assert len(fields) == 8
    assert unquote(fields[2].removeprefix('gameinfo:')) == 'one+use/ti+cket=1'


@pytest.mark.parametrize('value', ['', 'bad' + chr(13), 'bad' + chr(10), 'bad' + chr(0)])
def test_malformed_ticket_rejected(value: str) -> None:
    with pytest.raises(ValueError, match='Invalid Roblox Player authentication ticket'):
        ticket.build_auth_ticket_app_uri(value)
