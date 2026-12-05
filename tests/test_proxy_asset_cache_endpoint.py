"""The proxy serves cached assets over loopback plain HTTP.

No certificate is involved on this path, which is why it is the only place a
replacement can be handed over without terminating a client's TLS
(``ROUTING5.md`` section 17).
"""

from __future__ import annotations

import asyncio
import urllib.error
import urllib.request
from types import SimpleNamespace

from fleasion.proxy import master as proxy_master

ASSET_ID = '1818'
ASSET_TYPE = 1
PAYLOAD = b'cached-asset-bytes'


def _fetch(url: str) -> tuple[int, bytes, str]:
    """Fetch a URL with no proxy and no TLS, as a client would."""
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    try:
        with opener.open(url, timeout=10) as response:
            return (
                response.status,
                response.read(),
                response.headers.get('X-Fleasion-Source', ''),
            )
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(), exc.headers.get('X-Fleasion-Source', '')


def test_the_proxy_serves_cached_assets_over_plain_http_and_stops() -> None:
    """The endpoint resolves through the cache and disappears when stopped."""

    async def exercise() -> None:
        proxy = proxy_master.ProxyMaster.__new__(proxy_master.ProxyMaster)
        proxy.cache_manager = SimpleNamespace(
            get_raw_asset=lambda asset_id, asset_type: PAYLOAD
            if asset_id == ASSET_ID
            else None
        )
        proxy._asset_cache_server = None
        await proxy._start_asset_cache_server()
        url = proxy.asset_cache_url
        assert url is not None
        assert url.startswith('http://127.0.0.1:')
        status, body, source = await asyncio.to_thread(
            _fetch, f'{url}/asset/{ASSET_TYPE}/{ASSET_ID}'
        )
        assert (status, body, source) == (200, PAYLOAD, 'cache')
        missing_status, _, missing_source = await asyncio.to_thread(
            _fetch, f'{url}/asset/{ASSET_TYPE}/999999999999'
        )
        assert (missing_status, missing_source) == (404, 'miss')
        await proxy._stop_asset_cache_server()
        assert proxy.asset_cache_url is None

    asyncio.run(exercise())
