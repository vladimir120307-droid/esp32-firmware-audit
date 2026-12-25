"""ESP32 application and bootloader images: header, checksums, descriptors, signatures.

Written from esp_app_format.h, esp_app_desc.h, esp_bootloader_desc.h and the Secure Boot v2 chapter of the
ESP-IDF programming guide.
"""

from __future__ import annotations

import hashlib
import struct
import zlib
from dataclasses import dataclass, field

CHIPS = {
    0x00: "ESP32",
    0x02: "ESP32-S2",
    0x05: "ESP32-C3",
    0x09: "ESP32-S3",
    0x0C: "ESP32-C2",
    0x0D: "ESP32-C6",
    0x10: "ESP32-H2",
    0x12: "ESP32-P4",
    0x14: "ESP32-C61",
    0x17: "ESP32-C5",
    0x19: "ESP32-H21",
    0x1C: "ESP32-H4",
    0x20: "ESP32-S31",
}
SECTOR = 4096
BLOCK = 1216  # one Secure Boot v2 signature block, up to three share a sector


class BadImage(ValueError):
    pass


def text(raw: bytes) -> str:
    return raw.split(b"\0")[0].decode("utf-8", "replace").strip()


@dataclass
class Signature:
    kind: str  # "RSA-3072", "ECDSA P-256" ...
    key: str  # SHA-256 of the public key, the number that gets burnt into the chip
    valid: bool
    why: str = ""  # what is wrong


@dataclass
class Image:
    data: bytes  # from the header to the end of the image, without signature
    offset: int  # in the file it came from
    chip: str
    segments: list[tuple[int, int, int]]  # address, offset in data, length
    problems: list[str]
    app: dict[str, str] = field(default_factory=dict)  # from esp_app_desc_t
    boot: dict[str, str] = field(default_factory=dict)  # from esp_bootloader_desc_t
    signatures: list[Signature] = field(default_factory=list)
    slot: str = ""  # the partition it lies in

    @property
    def idf(self) -> str:
        return self.app.get("idf") or self.boot.get("idf") or ""


def parse(file: bytes, offset: int = 0) -> Image:
    """The image at this offset. Raises BadImage if there is none."""
    if len(file) < offset + 24 or file[offset] != 0xE9:
        raise BadImage("no image here")
    count = file[offset + 1]
    chip = struct.unpack_from("<H", file, offset + 12)[0]
    if not 1 <= count <= 16 or chip not in CHIPS:
        raise BadImage("the header makes no sense")
    problems, segments = [], []
    at, check = offset + 24, 0xEF
    for _ in range(count):
        if at + 8 > len(file):
            problems.append("the file ends in the middle of the image")
            break
        address, size = struct.unpack_from("<II", file, at)
        at += 8
        if size > 16 << 20 or at + size > len(file):
            problems.append("the file ends in the middle of the image")
            break
        segments.append((address, at - offset, size))
        for word in _xor(file[at : at + size]):
            check ^= word
        at += size
    if problems:
        return Image(file[offset:], offset, CHIPS[chip], segments, problems)
    at = offset + (at - offset + 16) // 16 * 16  # the checksum is the last byte of a 16 byte row
    if at > len(file) or file[at - 1] != check:
        problems.append("the checksum is wrong")
    if file[offset + 23] == 1:
        if file[at : at + 32] != hashlib.sha256(file[offset:at]).digest():
            problems.append("the SHA-256 at the end does not match")
        at += 32
    img = Image(file[offset:at], offset, CHIPS[chip], segments, problems)
    img.app, img.boot = _app(img), _boot(img)
    img.signatures = _signatures(file, offset, at)
    return img


def _xor(part: bytes) -> bytes:
    """XOR of all bytes, found by folding the data in halves."""
    n = int.from_bytes(part, "little")
    size = len(part)
    while size > 1:
        half = (size + 1) // 2
        n = (n >> 8 * half) ^ (n & (1 << 8 * half) - 1)
        size = half
    return bytes([n]) if size else b""


def _app(img: Image) -> dict[str, str]:
    """esp_app_desc_t lies at the start of the first segment."""
    if not img.segments:
        return {}
    d = img.data[img.segments[0][1] :][:256]
    if len(d) < 256 or struct.unpack_from("<I", d)[0] != 0xABCD5432:
        return {}
    secure = struct.unpack_from("<I", d, 4)[0]
    fields = struct.unpack_from("<32s32s16s16s32s32s", d, 16)
    version, name, time, date, idf = (text(f) for f in fields[:5])
    return {
        "version": version,
        "name": name,
        "built": f"{date} {time}".strip(),
        "idf": idf,
        "elf": fields[5].hex(),
        "secure_version": str(secure),
    }


def _boot(img: Image) -> dict[str, str]:
    """esp_bootloader_desc_t, in bootloaders since ESP-IDF 5.2."""
    if not img.segments:
        return {}
    d = img.data[img.segments[0][1] :][:80]
    if len(d) < 80 or d[0] != 80 or not d[8:9].isalnum():
        return {}
    return {"idf": text(d[8:40]), "built": text(d[40:64])}


def _signatures(file: bytes, start: int, end: int) -> list[Signature]:
    """Secure Boot v2 blocks in the first sector after the image, at most 64 KB of padding away."""
    first = start + (end - start + SECTOR - 1) // SECTOR * SECTOR
    for sector in range(first, min(first + (64 << 10), len(file) - BLOCK + 1), SECTOR):
        found = []
        for n in range(3):
            b = file[sector + n * BLOCK :][:BLOCK]
            if len(b) == BLOCK and b[0] == 0xE7 and b[1] in (2, 3):
                if struct.unpack_from("<I", b, 1196)[0] == zlib.crc32(b[:1196]):
                    found.append(_check(b, file[start:sector]))
        if found:
            return found
    return []


def _check(b: bytes, signed: bytes) -> Signature:
    if b[1] == 2:
        n = int.from_bytes(b[36:420], "little")
        e = struct.unpack_from("<I", b, 420)[0]
        kind, key, digest = "RSA-3072", b[36:812], hashlib.sha256(signed).digest()
        stated = b[4:36]
        ok = _pss(n, e, int.from_bytes(b[812:1196], "little"), digest)
    else:
        wide = b[2] == 1
        at = 52 if wide else 36
        curve = {1: P192, 2: P256, 3: P384}.get(b[at])
        if curve is None:
            return Signature("ECDSA", "", False, "unknown curve")
        kind, size = f"ECDSA {curve.name}", curve.size
        half = 48 if wide else 32
        digest = (hashlib.sha384 if wide else hashlib.sha256)(signed).digest()
        stated = b[4 : 4 + half]
        point, rs = b[at + 1 :][: 2 * half], b[at + 1 + 2 * half :][: 2 * half]
        key = b[at : at + 1] + point
        numbers = [int.from_bytes(p[i * size : (i + 1) * size], "little") for p in (point, rs) for i in (0, 1)]
        ok = _ecdsa(curve, *numbers, digest)
    fingerprint = hashlib.sha256(key).hexdigest()
    if stated != digest:
        return Signature(kind, fingerprint, False, "the image was changed after signing")
    return Signature(kind, fingerprint, ok, "" if ok else "the signature does not fit the key next to it")


def _pss(n: int, e: int, signature: int, digest: bytes) -> bool:
    """RSASSA-PSS with SHA-256, MGF1 and 32 bytes of salt, RFC 8017 section 9.1.2."""
    if n == 0:
        return False
    bits = n.bit_length() - 1
    size = (bits + 7) // 8
    em = pow(signature, e, n)
    if em.bit_length() > bits:
        return False
    em = em.to_bytes(size, "big")
    masked, h = em[: size - 33], em[size - 33 : -1]
    mask = b"".join(hashlib.sha256(h + i.to_bytes(4, "big")).digest() for i in range(size // 32 + 1))
    db = bytearray(a ^ b for a, b in zip(masked, mask))
    db[0] &= 0xFF >> 8 * size - bits
    if em[-1] != 0xBC or any(db[:-33]) or db[-33] != 1:
        return False
    return hashlib.sha256(bytes(8) + digest + bytes(db[-32:])).digest() == h


@dataclass(frozen=True)
class Curve:
    name: str
    size: int
    p: int
    b: int
    x: int
    y: int
    n: int


def _curve(name: str, size: int, *numbers: str) -> Curve:
    return Curve(name, size, *(int(v.replace(" ", ""), 16) for v in numbers))


P192 = _curve(
    "P-192",
    24,
    "FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFE FFFFFFFF FFFFFFFF",
    "64210519 E59C80E7 0FA7E9AB 72243049 FEB8DEEC C146B9B1",
    "188DA80E B03090F6 7CBF20EB 43A18800 F4FF0AFD 82FF1012",
    "07192B95 FFC8DA78 631011ED 6B24CDD5 73F977A1 1E794811",
    "FFFFFFFF FFFFFFFF FFFFFFFF 99DEF836 146BC9B1 B4D22831",
)
P256 = _curve(
    "P-256",
    32,
    "FFFFFFFF 00000001 00000000 00000000 00000000 FFFFFFFF FFFFFFFF FFFFFFFF",
    "5AC635D8 AA3A93E7 B3EBBD55 769886BC 651D06B0 CC53B0F6 3BCE3C3E 27D2604B",
    "6B17D1F2 E12C4247 F8BCE6E5 63A440F2 77037D81 2DEB33A0 F4A13945 D898C296",
    "4FE342E2 FE1A7F9B 8EE7EB4A 7C0F9E16 2BCE3357 6B315ECE CBB64068 37BF51F5",
    "FFFFFFFF 00000000 FFFFFFFF FFFFFFFF BCE6FAAD A7179E84 F3B9CAC2 FC632551",
)
P384 = _curve(
    "P-384",
    48,
    "FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFE FFFFFFFF 00000000 00000000 FFFFFFFF",
    "B3312FA7 E23EE7E4 988E056B E3F82D19 181D9C6E FE814112 0314088F 5013875A C656398D 8A2ED19D 2A85C8ED D3EC2AEF",
    "AA87CA22 BE8B0537 8EB1C71E F320AD74 6E1D3B62 8BA79B98 59F741E0 82542A38 5502F25D BF55296C 3A545E38 72760AB7",
    "3617DE4A 96262C6F 5D9E98BF 9292DC29 F8F41DBD 289A147C E9DA3113 B5F0B8C0 0A60B1CE 1D7E819D 7A431D7C 90EA0E5F",
    "FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF FFFFFFFF C7634D81 F4372DDF 581A0DB2 48B0A77A ECEC196A CCC52973",
)


def _ecdsa(c: Curve, qx: int, qy: int, r: int, s: int, digest: bytes) -> bool:
    if not (0 < r < c.n and 0 < s < c.n) or (qy * qy - qx**3 + 3 * qx - c.b) % c.p:
        return False

    def add(a, b):
        if a is None or b is None:
            return a or b
        if a[0] == b[0]:
            if (a[1] + b[1]) % c.p == 0:
                return None
            m = (3 * a[0] * a[0] - 3) * pow(2 * a[1], -1, c.p)
        else:
            m = (b[1] - a[1]) * pow(b[0] - a[0], -1, c.p)
        x = (m * m - a[0] - b[0]) % c.p
        return x, (m * (a[0] - x) - a[1]) % c.p

    def times(k, point):
        out = None
        while k:
            if k & 1:
                out = add(out, point)
            point = add(point, point)
            k >>= 1
        return out

    z = int.from_bytes(digest, "big") >> max(0, 8 * len(digest) - c.n.bit_length())
    w = pow(s, -1, c.n)
    point = add(times(z * w % c.n, (c.x, c.y)), times(r * w % c.n, (qx, qy)))
    return point is not None and point[0] % c.n == r
