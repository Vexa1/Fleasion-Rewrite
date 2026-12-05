"""The launcher's flag-cache reader and writer.

The format is taken from the Player's own ``[DFLog::FlagCache]`` messages: a
signature size, the signature, a compression byte, then the payload. These tests
build files to that sequence and check that the helper reads the settings back,
switches the trust-store flag, and leaves a file it cannot parse alone.
"""

from __future__ import annotations

import importlib.util
import json
import zlib
from pathlib import Path
from types import ModuleType

import pytest

LAUNCHER_PATH = Path(__file__).parents[1] / '.github' / 'scripts' / 'macos_player_launch.py'


@pytest.fixture(scope='module')
def launcher() -> ModuleType:
    spec = importlib.util.spec_from_file_location('macos_player_launch', LAUNCHER_PATH)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _cache_bytes(launcher: ModuleType, flag: str = 'True') -> bytes:
    signature = b'\xa5' * 88
    document = {'applicationSettings': {launcher.EMBEDDED_CA_FLAG: flag}}
    body = json.dumps(document).encode()
    return len(signature).to_bytes(4, 'little') + signature + b'\x01' + zlib.compress(body)


def test_reads_writer_layout(launcher: ModuleType, tmp_path: Path) -> None:
    path = tmp_path / 'flag_cache.dat'
    path.write_bytes(_cache_bytes(launcher))

    cache, detail = launcher.read_flag_cache(path)

    assert cache is not None, detail
    assert cache.order == 'little'
    assert cache.signature_size == 88
    assert cache.compression == 1
    assert cache.document['applicationSettings'][launcher.EMBEDDED_CA_FLAG] == 'True'
    assert '88 settings' in detail or '1 settings' in detail


def test_patch_switches_flag_and_keeps_signature(launcher: ModuleType, tmp_path: Path) -> None:
    path = tmp_path / 'flag_cache.dat'
    original = _cache_bytes(launcher)
    path.write_bytes(original)

    summary = launcher.patch_flag_cache(path)

    assert '=False' in summary
    patched = path.read_bytes()
    assert patched[:92] == original[:92], 'signature header must survive verbatim'
    cache, _ = launcher.read_flag_cache(path)
    assert cache is not None
    assert cache.document['applicationSettings'][launcher.EMBEDDED_CA_FLAG] == 'False'

    launcher.restore_flag_caches([path])
    assert path.read_bytes() == original


def test_unparsed_file_is_reported(launcher: ModuleType, tmp_path: Path) -> None:
    path = tmp_path / 'flag_cache.dat'
    path.write_bytes(b'not a flag cache')

    cache, detail = launcher.read_flag_cache(path)

    assert cache is None
    assert 'unparsed' in detail
    assert 'no applicationSettings' not in launcher.patch_flag_cache(path)
