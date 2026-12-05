"""Serve cached Roblox assets, and their replacements, over plain HTTP.

ROUTING5 section 16 measured the constraint this exists for: a tunnelled
connection to ``sc0.rbxcdn.com`` returns 167 KB, and the same host with TLS
terminated returns nothing but the handshake.  Splicing replacement bytes into a
terminated response therefore kills the fetch that was meant to carry them.

This is the no-interception half of that design.  Every Roblox connection stays a
tunnel; the bytes we would have spliced are served from Roblox's own cached assets
on a loopback endpoint that never presents a certificate of ours at all.  A client
reaches it over plain HTTP, so no trust decision is involved.
"""

from __future__ import annotations

import asyncio
import contextlib
import hashlib
from dataclasses import dataclass, field
from typing import TYPE_CHECKING
from urllib.parse import parse_qs, urlsplit

if TYPE_CHECKING:
    from collections.abc import Callable, Mapping

    AssetLookup = Callable[[str, int], 'bytes | None']

ASSET_PATH_PREFIX = '/asset/'
HEALTH_PATH = '/healthz'
MAX_REQUEST_BYTES = 8192
REQUEST_TIMEOUT_SECONDS = 10.0
MAX_RECORDED_REQUESTS = 20
# ``/asset/<type>/<id>`` has two path segments, and a request line has a method
# and a target
_TWO_PARTS = 2
_REASONS = {
    200: 'OK',
    400: 'Bad Request',
    404: 'Not Found',
    405: 'Method Not Allowed',
    431: 'Request Header Fields Too Large',
}


@dataclass
class CacheServerStats:
    """Counters for the plaintext endpoint, reported by the launch harness."""

    hits: int = 0
    misses: int = 0
    replacements: int = 0
    errors: int = 0
    bytes_served: int = 0
    requests: list[str] = field(default_factory=list)

    def as_dict(self) -> dict[str, object]:
        """Return the counters as a plain dictionary for JSON."""
        return {
            'hits': self.hits,
            'misses': self.misses,
            'replacements': self.replacements,
            'errors': self.errors,
            'bytes_served': self.bytes_served,
            'requests': list(self.requests),
        }

    def record(self, line: str) -> None:
        """Keep the most recent request lines, bounded so a run cannot grow."""
        if len(self.requests) < MAX_RECORDED_REQUESTS:
            self.requests.append(line)


def parse_asset_target(target: str) -> tuple[str, int] | None:
    """Return ``(asset_id, asset_type)`` from ``/asset/<type>/<id>`` or ``?type=``.

    The id is kept as text because Roblox asset ids are decimal strings and the
    lookup side keys on the same spelling it cached.
    """
    parsed = urlsplit(target)
    if not parsed.path.startswith(ASSET_PATH_PREFIX):
        return None
    parts = parsed.path[len(ASSET_PATH_PREFIX) :].strip('/').split('/')
    type_text: str
    id_text: str
    if len(parts) == _TWO_PARTS:
        type_text, id_text = parts
    elif len(parts) == 1:
        values = parse_qs(parsed.query, keep_blank_values=True).get('type', [])
        if len(values) != 1:
            return None
        type_text, id_text = values[0], parts[0]
    else:
        return None
    if not id_text.isascii() or not id_text.isdigit():
        return None
    if not type_text.isascii() or not type_text.isdigit():
        return None
    return id_text, int(type_text)


def request_line(raw: bytes) -> tuple[str, str] | None:
    """Return ``(method, target)`` from a raw request, or ``None`` if malformed."""
    text = raw.split(b'\r\n', 1)[0].decode('latin-1', 'replace')
    parts = text.split(' ')
    if len(parts) < _TWO_PARTS:
        return None
    return parts[0].upper(), parts[1]


class AssetCacheServer:
    """Serve assets from a cache lookup, preferring a configured replacement.

    ``lookup`` returns the cached bytes for ``(asset_id, asset_type)`` or ``None``;
    ``replacements`` maps the same key to the bytes that should be served instead.
    Nothing in this class speaks TLS.
    """

    def __init__(
        self,
        lookup: AssetLookup,
        *,
        replacements: Mapping[tuple[str, int], bytes] | None = None,
        host: str = '127.0.0.1',
        port: int = 0,
    ) -> None:
        """Bind the lookup and the initial replacement table."""
        self._lookup = lookup
        self._replacements = dict(replacements or {})
        self._host = host
        self._requested_port = port
        self._server: asyncio.AbstractServer | None = None
        self.stats = CacheServerStats()

    @property
    def url(self) -> str:
        """Return the loopback origin, which is always plain HTTP."""
        return f'http://{self._host}:{self.port}'

    @property
    def port(self) -> int:
        """Return the bound port (the requested one before ``start``)."""
        if self._server is None or not self._server.sockets:
            return self._requested_port
        address = self._server.sockets[0].getsockname()
        return int(address[1])

    def set_replacements(self, replacements: Mapping[tuple[str, int], bytes]) -> None:
        """Replace the whole replacement table."""
        self._replacements = dict(replacements)

    def resolve(self, asset_id: str, asset_type: int) -> tuple[str, bytes | None]:
        """Return ``(source, body)`` for one asset, replacement first."""
        replacement = self._replacements.get((asset_id, asset_type))
        if replacement is not None:
            return 'replacement', replacement
        return 'cache', self._lookup(asset_id, asset_type)

    async def start(self) -> None:
        """Start listening on the loopback interface only."""
        self._server = await asyncio.start_server(self._handle, self._host, self._requested_port)

    async def stop(self) -> None:
        """Stop listening and wait for the listener to close."""
        if self._server is None:
            return
        self._server.close()
        await self._server.wait_closed()
        self._server = None

    async def _handle(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """Answer one plaintext request and close the connection."""
        try:
            await self._answer(reader, writer)
        finally:
            writer.close()
            with contextlib.suppress(ConnectionError, OSError):
                await writer.wait_closed()

    async def _answer(self, reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
        """Read the request, then serve, refuse or report a miss."""
        try:
            raw = await asyncio.wait_for(reader.readuntil(b'\r\n\r\n'), REQUEST_TIMEOUT_SECONDS)
        except (
            TimeoutError,
            asyncio.IncompleteReadError,
            asyncio.LimitOverrunError,
            ConnectionError,
            OSError,
        ):
            self.stats.errors += 1
            return
        if len(raw) > MAX_REQUEST_BYTES:
            self.stats.errors += 1
            await self._write(writer, 431, b'', 'error', 'GET')
            return
        line = request_line(raw)
        if line is None:
            self.stats.errors += 1
            await self._write(writer, 400, b'', 'error', 'GET')
            return
        method, target = line
        if method not in {'GET', 'HEAD'}:
            self.stats.errors += 1
            await self._write(writer, 405, b'', 'error', method)
            return
        if urlsplit(target).path == HEALTH_PATH:
            await self._write(writer, 200, b'ok\n', 'health', method)
            return
        parsed = parse_asset_target(target)
        if parsed is None:
            self.stats.errors += 1
            await self._write(writer, 400, b'', 'error', method)
            return
        await self._serve_asset(writer, method, target, parsed)

    async def _serve_asset(
        self,
        writer: asyncio.StreamWriter,
        method: str,
        target: str,
        parsed: tuple[str, int],
    ) -> None:
        """Serve one parsed asset request from the replacement table or the cache."""
        asset_id, asset_type = parsed
        source, body = self.resolve(asset_id, asset_type)
        if body is None:
            self.stats.misses += 1
            self.stats.record(f'{method} {target} 404 miss {asset_id}/{asset_type}')
            await self._write(writer, 404, b'', 'miss', method)
            return
        if source == 'replacement':
            self.stats.replacements += 1
        else:
            self.stats.hits += 1
        self.stats.bytes_served += len(body)
        self.stats.record(
            f'{method} {target} 200 {source} {len(body)}B '
            f'sha256={hashlib.sha256(body).hexdigest()[:16]}'
        )
        await self._write(writer, 200, body, source, method)

    async def _write(
        self, writer: asyncio.StreamWriter, status: int, body: bytes, source: str, method: str
    ) -> None:
        """Write one response, announcing where the body came from."""
        head = (
            f'HTTP/1.1 {status} {_REASONS.get(status, "OK")}\r\n'
            f'Content-Type: application/octet-stream\r\n'
            f'Content-Length: {len(body)}\r\n'
            f'X-Fleasion-Source: {source}\r\n'
            'Connection: close\r\n\r\n'
        ).encode()
        with contextlib.suppress(ConnectionError, OSError):
            writer.write(head + (body if method == 'GET' else b''))
            await writer.drain()
