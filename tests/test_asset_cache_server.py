"""The plaintext asset server that carries replacements without terminating TLS."""

from __future__ import annotations

import asyncio
import hashlib
import http.client
from typing import TYPE_CHECKING

import pytest

from fleasion.proxy.cache_server import AssetCacheServer, parse_asset_target

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

ASSET_ID = '1818'
ASSET_TYPE = 1
ORIGINAL = (b'original-roblox-asset-bytes-' * 16) + bytes(range(64))
REPLACEMENT = b'fleasion-replacement-bytes-' * 8


def _get(server: AssetCacheServer, path: str, method: str = 'GET') -> tuple[int, bytes, dict[str, str]]:
    connection = http.client.HTTPConnection('127.0.0.1', server.port, timeout=10)
    connection.request(method, path)
    response = connection.getresponse()
    body = response.read()
    headers = {name.lower(): value for name, value in response.getheaders()}
    connection.close()
    return response.status, body, headers


def _run(
    lookup: Callable[[str, int], bytes | None],
    action: Callable[[AssetCacheServer], Awaitable[object]],
    *,
    replacements: dict[tuple[str, int], bytes] | None = None,
) -> object:
    async def main() -> object:
        server = AssetCacheServer(lookup, replacements=replacements)
        await server.start()
        try:
            return await action(server)
        finally:
            await server.stop()

    return asyncio.run(main())


async def _fetch(server: AssetCacheServer, path: str, method: str = 'GET'):
    return await asyncio.to_thread(_get, server, path, method)


def test_cached_asset_is_served_byte_identical() -> None:
    served: dict[str, object] = {}

    async def action(server: AssetCacheServer) -> None:
        status, body, headers = await _fetch(server, f'/asset/{ASSET_TYPE}/{ASSET_ID}')
        served.update(status=status, body=body, headers=headers, stats=server.stats.as_dict())

    _run(lambda asset_id, asset_type: ORIGINAL, action)

    assert served['status'] == 200
    assert served['body'] == ORIGINAL
    assert served['headers']['x-fleasion-source'] == 'cache'
    stats = served['stats']
    assert isinstance(stats, dict)
    assert stats['hits'] == 1
    assert stats['bytes_served'] == len(ORIGINAL)
    assert hashlib.sha256(ORIGINAL).hexdigest()[:16] in str(stats['requests'])


def test_replacement_wins_over_the_cache() -> None:
    served: dict[str, object] = {}
    replacements = {(ASSET_ID, ASSET_TYPE): REPLACEMENT}

    async def action(server: AssetCacheServer) -> None:
        status, body, headers = await _fetch(server, f'/asset/{ASSET_TYPE}/{ASSET_ID}')
        served.update(status=status, body=body, headers=headers, stats=server.stats.as_dict())

    _run(lambda asset_id, asset_type: ORIGINAL, action, replacements=replacements)

    assert served['status'] == 200
    assert served['body'] == REPLACEMENT
    assert served['headers']['x-fleasion-source'] == 'replacement'
    stats = served['stats']
    assert isinstance(stats, dict)
    assert stats['replacements'] == 1
    assert stats['hits'] == 0


def test_miss_is_404_and_counted() -> None:
    served: dict[str, object] = {}

    async def action(server: AssetCacheServer) -> None:
        status, body, headers = await _fetch(server, f'/asset/{ASSET_TYPE}/{ASSET_ID}')
        served.update(status=status, body=body, headers=headers, stats=server.stats.as_dict())

    _run(lambda asset_id, asset_type: None, action)

    assert served['status'] == 404
    assert served['body'] == b''
    assert served['headers']['x-fleasion-source'] == 'miss'
    stats = served['stats']
    assert isinstance(stats, dict)
    assert stats['misses'] == 1


def test_endpoint_is_plain_http_and_answers_health() -> None:
    served: dict[str, object] = {}

    async def action(server: AssetCacheServer) -> None:
        assert server.url.startswith('http://127.0.0.1:')
        status, body, _ = await _fetch(server, '/healthz')
        served.update(status=status, body=body)

    _run(lambda asset_id, asset_type: None, action)

    assert served['status'] == 200
    assert served['body'] == b'ok\n'


def test_head_reports_the_length_without_a_body() -> None:
    served: dict[str, object] = {}

    async def action(server: AssetCacheServer) -> None:
        status, body, headers = await _fetch(server, f'/asset/{ASSET_TYPE}/{ASSET_ID}', 'HEAD')
        served.update(status=status, body=body, headers=headers)

    _run(lambda asset_id, asset_type: ORIGINAL, action)

    assert served['status'] == 200
    assert served['body'] == b''
    headers = served['headers']
    assert isinstance(headers, dict)
    assert headers['content-length'] == str(len(ORIGINAL))


@pytest.mark.parametrize(
    ('target', 'expected'),
    [
        ('/asset/1/1818', ('1818', 1)),
        ('/asset/1818?type=1', ('1818', 1)),
        ('/asset/24/123456/?v=2', ('123456', 24)),
        ('/asset/x/1818', None),
        ('/asset/1/1818/9', None),
        ('/asset/1818', None),
        ('/other/1/1818', None),
    ],
)
def test_asset_target_parsing(target: str, expected: tuple[str, int] | None) -> None:
    assert parse_asset_target(target) == expected
