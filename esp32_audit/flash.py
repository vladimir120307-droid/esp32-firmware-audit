"""Finds the pieces of a firmware in a single file, a dump of the whole flash or a build folder."""

from __future__ import annotations

import gzip
import hashlib
import json
import math
import re
import struct
import zlib
from bisect import bisect_right
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass, field
from pathlib import Path

from . import image
from .image import BadImage, Image

SECTOR = 4096
TYPES = {
    (0, 0x00): "factory",
    (0, 0x20): "test",
    (1, 0x00): "otadata",
    (1, 0x01): "phy",
    (1, 0x02): "nvs",
    (1, 0x03): "coredump",
    (1, 0x04): "nvs_keys",
    (1, 0x05): "efuse_em",
    (1, 0x81): "fat",
    (1, 0x82): "spiffs",
    (1, 0x83): "littlefs",
} | {(0, 0x10 + i): f"ota_{i}" for i in range(16)}


@dataclass(frozen=True)
class Partition:
    name: str
    type: int
    subtype: int
    offset: int
    size: int
    encrypted: bool

    @property
    def kind(self) -> str:
        return TYPES.get((self.type, self.subtype), "app" if self.type == 0 else "data")


@dataclass(frozen=True)
class Region:
    """A stretch of the flash and what is in it: an image, plain or scrambled data, nothing, or not known."""

    name: str
    kind: str
    offset: int
    size: int
    encrypted: bool  # as the partition table demands it
    state: str


@dataclass(frozen=True)
class Place:
    piece: str
    offset: int | None  # in the file, None if it is no place in there
    text: str
    link: str = ""


class Piece:
    """Something to search, with the readable text pulled out once, so that every search is quick."""

    def __init__(self, name: str, offset: int, data: bytes):
        self.name, self.offset, self.data = name, offset, data
        self._places, self._starts, runs, at = [], [], [], 1
        for m in re.finditer(rb"[\t\n\r -~]{5,}", data):
            self._places.append(m.start())
            self._starts.append(at)
            runs.append(m[0])
            at += len(m[0]) + 1
        self.text = b"\0" + b"\0".join(runs) + b"\0"

    def find(self, pattern: bytes | re.Pattern) -> Iterator[tuple[int, re.Match]]:
        """Matches in the readable text and where in the file they are."""
        for m in re.finditer(pattern, self.text):
            i = bisect_right(self._starts, m.start()) - 1
            if i >= 0:
                yield self.offset + self._places[i] + m.start() - self._starts[i], m


@dataclass
class Firmware:
    name: str
    data: bytes = b""  # the file, or the app if it came from a folder
    apps: list[Image] = field(default_factory=list)  # the one that will run comes first
    boot: Image | None = None
    table: list[Partition] = field(default_factory=list)
    table_at: int = 0x8000
    blobs: dict[str, tuple[int, bytes]] = field(default_factory=dict)  # other partitions: offset in the file, content
    config: dict = field(default_factory=dict)  # sdkconfig
    libraries: dict[str, str] = field(default_factory=dict)  # what the project adds, name to version
    dump: bool = False  # one file with everything, as it lies in the flash

    @property
    def app(self) -> Image | None:
        return self.apps[0] if self.apps else None

    @property
    def chip(self) -> str:
        return next((i.chip for i in (*self.apps, self.boot) if i), "")

    @property
    def sha256(self) -> str:
        return hashlib.sha256(self.data).hexdigest()

    def partitions(self, *kinds: str) -> list[Partition]:
        return [p for p in self.table if p.kind in kinds]

    def pieces(self) -> list[Piece]:
        out = [Piece(name, a.offset, a.data) for name, a in self.images()]
        return out + [Piece(name, at, blob) for name, (at, blob) in self.blobs.items() if state(blob) == "plain"]

    def images(self) -> list[tuple[str, Image]]:
        names = ["app"] if len(self.apps) == 1 else [a.slot or f"app {i + 1}" for i, a in enumerate(self.apps)]
        return list(zip(names, self.apps)) + ([("bootloader", self.boot)] if self.boot else [])

    def map(self) -> list[Region]:
        if not self.table:
            return []
        first = 0x1000 if self.chip in ("ESP32", "ESP32-S2") else 0x2000 if self.chip in ("ESP32-P4", "ESP32-C5") else 0
        here = "image" if self.boot else "not known"
        out = [
            Region("bootloader", "bootloader", first, self.table_at - first, False, here),
            Region("partition table", "table", self.table_at, SECTOR, False, "plain"),
        ]
        slots = {a.slot for a in self.apps} or {None}
        for p in sorted(self.table, key=lambda p: p.offset):
            if p.kind in slots:
                here = "image"
            else:
                here = state(self.blobs[p.name][1]) if p.name in self.blobs else "not known"
            out.append(Region(p.name, p.kind, p.offset, p.size, p.encrypted, here))
        return out


def entropy(data: bytes) -> float:
    """Bits per byte. Encrypted data comes close to 8."""
    n = len(data)
    return -sum(c / n * math.log2(c / n) for c in Counter(data).values()) if n else 0.0


def state(data: bytes) -> str:
    if not data.strip(b"\xff"):
        return "empty"
    sectors = (data[i : i + SECTOR] for i in range(0, len(data), SECTOR))
    used = b"".join(s for s in sectors if s.strip(b"\xff"))
    return "scrambled" if len(used) >= SECTOR and entropy(used) > 7.9 else "plain"


def partitions(data: bytes, at: int = 0) -> list[Partition]:
    out = []
    for i in range(at, min(at + 0xC00, len(data) - 31), 32):
        if data[i : i + 2] != b"\xaa\x50":
            break
        kind, sub, offset, size, name, flags = struct.unpack_from("<BBII16sI", data, i + 2)
        out.append(Partition(image.text(name), kind, sub, offset, size, bool(flags & 1)))
    return out


def load(path: str | Path) -> Firmware:
    path = Path(path)
    return _folder(path) if path.is_dir() else read(path.read_bytes(), path.name)


def read(data: bytes, name: str = "firmware.bin") -> Firmware:
    """A single file: an app, a bootloader, a partition table or everything together."""
    if data[:2] == b"\x1f\x8b":
        data = gzip.decompress(data)
    fw = Firmware(name, data)
    for at in range(0x7000, min(len(data), 0x40000), 0x1000):
        if data[at : at + 2] == b"\xaa\x50" and (table := partitions(data, at)):
            # A merged file starts at 0, or at 0x1000 where the ESP32 has its bootloader.
            for start in (0, 0x1000):
                if any(data[p.offset - start :][:1] == b"\xe9" for p in table if p.type == 0):
                    return _dump(fw, table, at, start)
    try:
        found = image.parse(data)
    except BadImage:
        if table := partitions(data):
            fw.table = table
            return fw
        if len(data) >= SECTOR and state(data[: 1 << 20]) == "scrambled":
            raise BadImage("this looks encrypted. If it was read from a device, flash encryption does its job. Take the image from the build instead") from None
        raise BadImage("this is neither an ESP32 image nor a dump of its flash") from None
    if found.app or not found.boot:
        fw.apps = [found]
    else:
        fw.boot = found
    return fw


def _dump(fw: Firmware, table: list[Partition], at: int, start: int) -> Firmware:
    fw.table, fw.table_at, fw.dump = table, at + start, True
    for place in (0, 0x1000, 0x2000):
        try:
            fw.boot = image.parse(fw.data[:at], place - start) if place >= start else None
        except BadImage:
            continue
        if fw.boot:
            break
    for p in table:
        begin, end = p.offset - start, p.offset - start + p.size
        if p.type == 0:
            try:
                app = image.parse(fw.data[:end], begin)
                app.slot = p.kind
                fw.apps.append(app)
                continue
            except BadImage:
                pass
        if part := fw.data[begin:end]:
            fw.blobs[p.name] = (begin, part)
    running = _running(fw)
    fw.apps.sort(key=lambda a: a.slot != running)
    return fw


def _running(fw: Firmware) -> str:
    """Which app starts, from the two sectors of otadata."""
    slots = len([p for p in fw.table if p.kind.startswith("ota_")])
    best = 0
    for p in fw.partitions("otadata"):
        blob = fw.blobs.get(p.name, (0, b""))[1]
        for at in (0, SECTOR):
            entry = blob[at : at + 32]
            if len(entry) == 32:
                number, check = struct.unpack("<I24xI", entry)
                if number != 0xFFFFFFFF and check == zlib.crc32(entry[:4], 0xFFFFFFFF):
                    best = max(best, number)
    if best and slots:
        return f"ota_{(best - 1) % slots}"
    return "factory" if fw.partitions("factory") else "ota_0"


def _folder(folder: Path) -> Firmware:
    """The build folder of ESP-IDF (build) or PlatformIO (.pio/build/<name>)."""

    def one(*names: str) -> Path | None:
        return next((folder / n for n in names if (folder / n).is_file()), None)

    app = one("firmware.bin")
    if args := one("flasher_args.json"):
        named = json.loads(args.read_text(encoding="utf-8")).get("app", {}).get("file", "")
        app = app or one(named)
    if app is None:
        raise BadImage(f"no firmware in {folder}. Give me the folder that holds the .bin of your app")
    fw = Firmware(app.name, app.read_bytes())
    fw.apps = [image.parse(fw.data)]
    if f := one("bootloader.bin", "bootloader/bootloader.bin"):
        fw.boot = image.parse(f.read_bytes())
    if f := one("partitions.bin", "partition_table/partition-table.bin"):
        fw.table = partitions(f.read_bytes())
        fw.apps[0].slot = next((p.kind for p in fw.table if p.type == 0), "")
    for kind in ("littlefs", "spiffs", "fatfs", "nvs"):
        if f := one(f"{kind}.bin"):
            home = next((p.name for p in fw.table if p.kind in (kind, "spiffs", "fat")), kind)
            fw.blobs[home] = (0, f.read_bytes())
    if f := one("config/sdkconfig.json"):
        fw.config = json.loads(f.read_text(encoding="utf-8"))
    elif f := one("sdkconfig", "../sdkconfig", f"../../../sdkconfig.{folder.name}"):
        fw.config = _sdkconfig(f.read_text(encoding="utf-8"))
    if at := fw.config.get("PARTITION_TABLE_OFFSET"):
        fw.table_at = int(str(at), 0)
    if f := one("../dependencies.lock", f"../../../dependencies.lock.{folder.name}", "../../../dependencies.lock"):
        fw.libraries |= _lock(f.read_text(encoding="utf-8"))
    for f in sorted(folder.glob(f"../../libdeps/{folder.name}/*/.piopm")):
        library = json.loads(f.read_text(encoding="utf-8"))
        fw.libraries[library["name"]] = library["version"]
    return fw


def _sdkconfig(content: str) -> dict:
    out = {}
    for line in content.splitlines():
        if m := re.match(r"CONFIG_(\w+)=(.*)", line):
            out[m[1]] = True if m[2] == "y" else m[2].strip('"')
        elif m := re.match(r"# CONFIG_(\w+) is not set", line):
            out[m[1]] = False
    return out


def _lock(content: str) -> dict[str, str]:
    """Names and versions from dependencies.lock, a YAML file that always has the same shape."""
    body = content.partition("dependencies:\n")[2]
    found = re.findall(r"^  (\S+):\n((?:    .*\n|\n)+)", body, re.M)
    versions = {name: re.search(r"^    version: ['\"]?([^'\"\s]+)", rest, re.M) for name, rest in found}
    return {name: v[1] for name, v in versions.items() if v and name != "idf"}
