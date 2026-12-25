"""Just enough DER to read the dates and keys of certificates and to tell real private keys from look-alikes."""

from __future__ import annotations

import base64
import binascii
import datetime as dt
import re
from dataclasses import dataclass

NAMES = {
    "2.5.4.3": "CN",
    "2.5.4.10": "O",
    "1.2.840.113549.1.1.4": "MD5",
    "1.2.840.113549.1.1.5": "SHA-1",
    "1.2.840.113549.1.1.11": "SHA-256",
    "1.2.840.113549.1.1.12": "SHA-384",
    "1.2.840.113549.1.1.13": "SHA-512",
    "1.2.840.113549.1.1.10": "RSA-PSS",
    "1.2.840.10045.4.1": "SHA-1",
    "1.2.840.10045.4.3.2": "SHA-256",
    "1.2.840.10045.4.3.3": "SHA-384",
    "1.2.840.10045.4.3.4": "SHA-512",
    "1.3.101.112": "Ed25519",
}
RSA_KEY = "1.2.840.113549.1.1.1"


class BadDer(ValueError):
    pass


def element(d: bytes, at: int = 0) -> tuple[int, int, int]:
    """Tag, start and end of the content."""
    try:
        tag, size = d[at], d[at + 1]
        at += 2
        if size & 0x80:
            n = size & 0x7F
            if not 1 <= n <= 4:
                raise BadDer("bad length")
            size = int.from_bytes(d[at : at + n], "big")
            at += n
    except IndexError:
        raise BadDer("cut off") from None
    if at + size > len(d):
        raise BadDer("cut off")
    return tag, at, at + size


def children(d: bytes, at: int, end: int) -> list[tuple[int, int, int]]:
    out = []
    while at < end:
        tag, a, b = element(d, at)
        out.append((tag, a, b))
        at = b
    return out


def _oid(raw: bytes) -> str:
    out, n = [raw[0] // 40, raw[0] % 40], 0
    for b in raw[1:]:
        n = n << 7 | b & 0x7F
        if not b & 0x80:
            out.append(n)
            n = 0
    return ".".join(map(str, out))


@dataclass(frozen=True)
class Certificate:
    subject: str
    issuer: str
    starts: dt.date
    ends: dt.date
    signed_with: str
    key_bits: int  # RSA only, else 0

    @property
    def own(self) -> bool:
        return self.subject == self.issuer


def certificate(d: bytes) -> Certificate:
    try:
        _, a, b = element(d)
        body, algorithm, _ = children(d, a, b)[:3]
        fields = children(d, body[1], body[2])
        if fields[0][0] == 0xA0:
            fields = fields[1:]
        _, _, issuer, validity, subject, key = fields[:6]
        starts, ends = (_date(d[t], d[a:b]) for t, a, b in _with_tags(d, validity))
        kind = d[slice(*element(d, algorithm[1])[1:])]
        oid = _oid(kind)
        info, bits = children(d, key[1], key[2])
        size = 0
        if _oid(d[slice(*element(d, info[1])[1:])]) == RSA_KEY:
            _, a, b = element(d, bits[1] + 1)
            _, a, b = children(d, a, b)[0]
            size = int.from_bytes(d[a:b], "big").bit_length()
        return Certificate(_name(d, subject), _name(d, issuer), starts, ends, NAMES.get(oid, oid), size)
    except (IndexError, ValueError) as e:
        raise BadDer(str(e)) from None


def _with_tags(d, parent):
    at = parent[1]
    while at < parent[2]:
        _, a, b = element(d, at)
        yield at, a, b
        at = b


def _date(tag: int, raw: bytes) -> dt.date:
    s = raw.decode("ascii")
    if tag == 0x17:  # UTCTime has two digits for the year
        s = ("19" if s[:2] >= "50" else "20") + s
    return dt.datetime.strptime(s[:8], "%Y%m%d").date()


def _name(d: bytes, where) -> str:
    found = {}
    for _, a, b in children(d, where[1], where[2]):
        for _, a2, b2 in children(d, a, b):
            kind, value = children(d, a2, b2)[:2]
            found[NAMES.get(_oid(d[kind[1] : kind[2]]))] = d[value[1] : value[2]].decode("utf-8", "replace")
    return found.get("CN") or found.get("O") or "?"


def is_private_key(d: bytes) -> str | None:
    """Kind of private key if this is one: PKCS#1, SEC1 or PKCS#8."""
    try:
        tag, a, b = element(d)
        parts = children(d, a, b)
        if tag != 0x30 or len(parts) < 2 or parts[0][0] != 2:
            return None
        numbers = [p for p in parts if p[0] == 2]
        if len(parts) >= 9 and len(numbers) >= 9:
            return f"RSA-{int.from_bytes(d[parts[1][1] : parts[1][2]], 'big').bit_length()}"
        if parts[1][0] == 4 and parts[1][2] - parts[1][1] in (24, 28, 32, 48, 66):
            return "EC"
        if parts[1][0] == 0x30 and len(parts) >= 3 and parts[2][0] == 4:
            kind = _oid(d[slice(*element(d, parts[1][1])[1:])])
            return "RSA" if kind == RSA_KEY else NAMES.get(kind, "EC")
    except (BadDer, IndexError):
        pass
    return None


PEM = re.compile(rb"-----BEGIN ([A-Z0-9 ]+)-----((?:[A-Za-z0-9+/=\s]|\\n|\\r){40,20000}?)-----END \1-----")


def pem(data: bytes):
    """Offset, label and content of every complete PEM block. The markers alone, as in mbedTLS, don't count."""
    for m in PEM.finditer(data):
        body = re.sub(rb"\\[nr]|\s", b"", m[2])
        try:
            yield m.start(), m[1].decode(), base64.b64decode(body, validate=True)
        except binascii.Error:
            continue


def embedded(data: bytes):
    """DER certificates and keys that lie in the data as they are, the way EMBED_FILES puts them there."""
    for m in re.finditer(rb"\x30\x82", data):
        at = m.start()
        try:
            _, _, end = element(data, at)
        except BadDer:
            continue
        if not 200 < end - at < 8192:
            continue
        d = data[at:end]
        if kind := is_private_key(d):
            yield at, "PRIVATE KEY", d, kind
        elif d[4:6] == b"\x30\x82":
            try:
                certificate(d)
            except BadDer:
                continue
            yield at, "CERTIFICATE", d, ""
    for m in re.finditer(rb"\x30[\x5f\x74\x77\x81]\x02?\x01\x01\x04|\x30\x81[\x87\xa4\xb6]\x02\x01", data):
        try:
            _, _, end = element(data, m.start())
        except BadDer:
            continue
        if kind := is_private_key(data[m.start() : end]):
            yield m.start(), "PRIVATE KEY", data[m.start() : end], kind
