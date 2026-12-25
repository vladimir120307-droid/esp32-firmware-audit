"""Reads an NVS partition that is not encrypted. Format: components/nvs_flash in ESP-IDF."""

from __future__ import annotations

import struct
import zlib
from dataclasses import dataclass

PAGE = 4096
NUMBERS = {0x01: "B", 0x11: "b", 0x02: "H", 0x12: "h", 0x04: "I", 0x14: "i", 0x08: "Q", 0x18: "q"}
STRING, BLOB_OLD, BLOB, BLOB_INDEX = 0x21, 0x41, 0x42, 0x48


@dataclass(frozen=True)
class Entry:
    space: str
    key: str
    value: int | str | bytes
    offset: int  # of the entry inside the partition


def _crc(data: bytes) -> int:
    return zlib.crc32(data, 0xFFFFFFFF)


def pages(data: bytes):
    """Offsets of pages in use whose header is intact."""
    for at in range(0, len(data) - PAGE + 1, PAGE):
        state = struct.unpack_from("<I", data, at)[0]
        if state in (0xFFFFFFFE, 0xFFFFFFFC, 0xFFFFFFF8):
            if struct.unpack_from("<I", data, at + 28)[0] == _crc(data[at + 4 : at + 28]):
                yield at


def looks_like_nvs(data: bytes) -> bool:
    return next(pages(data), None) is not None


def read(data: bytes) -> list[Entry]:
    """All entries that count, the newest version of each. Damaged entries are left out."""
    spaces: dict[int, str] = {}
    items: dict[tuple[int, str, int], tuple] = {}
    order = sorted(pages(data), key=lambda at: struct.unpack_from("<I", data, at + 4)[0])
    for page in order:
        states = data[page + 32 : page + 64]
        n = 0
        while n < 126:
            at = page + 64 + 32 * n
            written = states[n // 4] >> 2 * (n % 4) & 3 == 2
            item = data[at : at + 32]
            space, kind, span, chunk, crc = struct.unpack_from("<BBBBI", item)
            if not written or crc != _crc(item[:4] + item[8:]) or not 1 <= span <= 126 - n:
                n += 1
                continue
            key = item[8:24].split(b"\0")[0].decode("ascii", "replace")
            if kind in NUMBERS:
                value = struct.unpack_from("<" + NUMBERS[kind], item, 24)[0]
                if space == 0:
                    spaces[value] = key
                else:
                    items[space, key, -1] = (value, at)
            elif kind in (STRING, BLOB_OLD, BLOB):
                size, _, check = struct.unpack_from("<HHI", item, 24)
                body = data[at + 32 : at + 32 + size]
                if check == _crc(body):
                    items[space, key, chunk if kind == BLOB else -1] = (body, at, kind)
            elif kind == BLOB_INDEX:
                size, count, start = struct.unpack_from("<IBB", item, 24)
                items[space, key, -1] = ((size, count, start), at)
            n += span
    out = []
    for (space, key, chunk), (value, at, *kind) in items.items():
        if chunk != -1:
            continue
        if isinstance(value, tuple):  # a blob in pieces
            size, count, start = value
            pieces = [items.get((space, key, start + i), (b"",))[0] for i in range(count)]
            value = b"".join(p for p in pieces if isinstance(p, bytes))
            if len(value) != size:
                continue
        elif kind == [STRING]:
            value = value.rstrip(b"\0").decode("utf-8", "replace")
        out.append(Entry(spaces.get(space, f"#{space}"), key, value, at))
    return out
