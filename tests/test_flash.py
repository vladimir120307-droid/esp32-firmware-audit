import json
import struct
import zlib

import pytest
from make import TWO_SLOTS, app, boot, device, flash, table

from esp32_audit.flash import load, read
from esp32_audit.image import BadImage


def test_whole_flash():
    data = device(app(b"one"))
    for file in (data, data[0x1000:]):  # some tools leave out the first 4 KB
        fw = read(file)
        assert fw.dump and fw.boot and fw.app.app["name"] == "thing"
        assert [(p.name, p.kind, p.offset) for p in fw.table][2:] == [("ota_0", "ota_0", 0x10000), ("ota_1", "ota_1", 0x20000)]
        assert {r.name: r.state for r in fw.map()} == {
            "bootloader": "image", "partition table": "plain", "nvs": "empty", "otadata": "empty", "ota_0": "image", "ota_1": "empty",
        }  # fmt: skip


def otadata(*numbers: int) -> bytes:
    out = b""
    for n in numbers:
        raw = struct.pack("<I", n)
        out += (raw + b"\xff" * 24 + struct.pack("<I", zlib.crc32(raw, 0xFFFFFFFF))).ljust(0x1000, b"\xff")
    return out


@pytest.mark.parametrize("numbers, runs", [((1, 0xFFFFFFFF), "old"), ((1, 2), "new"), ((3, 2), "old")])
def test_the_running_slot_comes_first(numbers, runs):
    data = device(app(name="old"), otadata=otadata(*numbers), ota_1=app(name="new"))
    assert read(data).app.app["name"] == runs


def test_parts_alone():
    assert read(app()).app and not read(app()).boot
    assert read(boot()).boot and not read(boot()).apps
    assert [p.name for p in read(table(*TWO_SLOTS)).table] == ["nvs", "otadata", "ota_0", "ota_1"]


def test_not_a_firmware():
    with pytest.raises(BadImage, match="neither"):
        read(b"hello")
    noise = b"".join(zlib.crc32(bytes([n % 256, n // 256])).to_bytes(4, "little") for n in range(9000))
    with pytest.raises(BadImage, match="encrypted"):
        read(noise)


def test_a_foreign_table_does_not_crash():
    rows = (("nvs", "nvs", 0xFFFFF000, 0xFFFFFFFF), ("ota_0", "ota_0", 0x10000, 0xFFFFFFF0))
    assert read(flash({0x1000: boot(), 0x8000: table(*rows), 0x10000: app()})).apps


def test_build_folder(tmp_path):
    (tmp_path / "bootloader").mkdir()
    (tmp_path / "partition_table").mkdir()
    (tmp_path / "config").mkdir()
    (tmp_path / "bootloader/bootloader.bin").write_bytes(boot())
    (tmp_path / "partition_table/partition-table.bin").write_bytes(table(*TWO_SLOTS))
    (tmp_path / "thing.bin").write_bytes(app())
    (tmp_path / "config/sdkconfig.json").write_text(json.dumps({"SECURE_BOOT": True, "LOG_DEFAULT_LEVEL": 2}))
    (tmp_path / "flasher_args.json").write_text(json.dumps({"app": {"offset": "0x10000", "file": "thing.bin"}}))
    fw = load(tmp_path)
    assert fw.boot and fw.app and len(fw.table) == 4 and fw.config["SECURE_BOOT"] is True and not fw.dump
    with pytest.raises(BadImage):
        load(tmp_path / "config")
