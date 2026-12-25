"""Small images made on the spot, so every test shows what it needs."""

import hashlib
import struct


def image(first: bytes, more: bytes = b"", chip: int = 0) -> bytes:
    """What esptool's elf2image writes: header, two segments, checksum, SHA-256."""
    header = struct.pack("<BBBBI", 0xE9, 2, 2, 0x20, 0x40080000) + struct.pack("<BBBBHBHH4xB", 0xEE, 0, 0, 0, chip, 0, 0, 0xFFFF, 1)
    out, check = header, 0xEF
    for address, part in ((0x3F400020, first), (0x3FFB0000, more)):
        part += b"\0" * (-len(part) % 4)
        out += struct.pack("<II", address, len(part)) + part
        for byte in part:
            check ^= byte
    out += b"\0" * (15 - len(out) % 16) + bytes([check])
    return out + hashlib.sha256(out).digest()


def app(*texts: bytes, chip: int = 0, idf: str = "v5.5.6", version: str = "2.4.0", name: str = "thing", secure: int = 0) -> bytes:
    about = struct.pack(
        "<II8x32s32s16s16s32s32s80x", 0xABCD5432, secure, version.encode(), name.encode(), b"10:20:30", b"Dec 24 2026", idf.encode(), bytes(32)
    )  # fmt: skip
    return image(about, b"\0" + b"\0".join(texts) + b"\0", chip)


def boot(*texts: bytes, chip: int = 0, idf: str = "v5.5.6") -> bytes:
    about = struct.pack("<B7x32s24s16x", 80, idf.encode(), b"Dec 24 2026 10:20:30")
    return image(about, b"\0" + b"\0".join(texts) + b"\0", chip)


KINDS = {"factory": (0, 0), "ota_0": (0, 0x10), "ota_1": (0, 0x11), "test": (0, 0x20), "otadata": (1, 0), "nvs": (1, 2), "coredump": (1, 3), "nvs_keys": (1, 4)}  # fmt: skip


def table(*rows: tuple) -> bytes:
    """Rows are name, kind, offset, size and optionally True for encrypted."""
    out = b""
    for name, kind, offset, size, *flag in rows:
        out += struct.pack("<2sBBII16sI", b"\xaa\x50", *KINDS[kind], offset, size, name.encode(), int(any(flag)))
    return (out + b"\xeb\xeb" + b"\xff" * 14 + hashlib.md5(out).digest()).ljust(0xC00, b"\xff")


TWO_SLOTS = (("nvs", "nvs", 0x9000, 0x5000), ("otadata", "otadata", 0xE000, 0x2000), ("ota_0", "ota_0", 0x10000, 0x10000), ("ota_1", "ota_1", 0x20000, 0x10000))  # fmt: skip


def flash(parts: dict[int, bytes], size: int = 0x40000) -> bytes:
    out = bytearray(b"\xff" * size)
    for at, part in parts.items():
        out[at : at + len(part)] = part
    return bytes(out)


def device(app_: bytes, boot_: bytes | None = None, rows=TWO_SLOTS, **more: bytes) -> bytes:
    """A whole flash: boot loader, table, app and what the other partitions hold, by name."""
    where = {r[0]: r[2] for r in rows}
    return flash({0x1000: boot_ or boot(), 0x8000: table(*rows), 0x10000: app_} | {where[n]: b for n, b in more.items()})
