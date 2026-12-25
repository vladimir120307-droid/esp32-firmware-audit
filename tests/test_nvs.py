import csv
import random

from esp32_audit.nvs import read


def test_what_espressif_writes(espressif, tmp_path):
    long = bytes(random.Random(1).randrange(256) for _ in range(9000))  # longer than two pages
    rows = [("wifi", "namespace", "", ""), ("ssid", "data", "string", "Emmas Garden"), ("tries", "data", "u8", 7), ("below", "data", "i16", -300)]
    rows += [("huge", "data", "u64", 2**63), ("second", "namespace", "", ""), ("blob", "data", "hex2bin", long.hex()), ("ssid", "data", "string", "x" * 300)]
    with (tmp_path / "in.csv").open("w", newline="") as f:
        csv.writer(f).writerows([("key", "type", "encoding", "value"), *rows])
    espressif("esp_idf_nvs_partition_gen", "generate", tmp_path / "in.csv", tmp_path / "nvs.bin", "0x8000")
    data = (tmp_path / "nvs.bin").read_bytes()
    found = {(e.space, e.key): e.value for e in read(data)}
    text = lambda v: v.rstrip(b"\0").decode() if isinstance(v, bytes) else v  # noqa: E731
    assert text(found["wifi", "ssid"]) == "Emmas Garden" and text(found["second", "ssid"]) == "x" * 300
    assert (found["wifi", "tries"], found["wifi", "below"], found["wifi", "huge"]) == (7, -300, 2**63)
    assert found["second", "blob"] == long
    for e in read(data):
        if e.key == "tries":
            assert data[e.offset + 24] == 7

    dice = random.Random(2)
    for _ in range(300):  # damaged storage must not stop the report
        bad = bytearray(data)
        for _ in range(20):
            bad[dice.randrange(len(bad))] = dice.randrange(256)
        read(bytes(bad[: dice.randrange(len(bad))]))


def test_nothing():
    assert read(b"") == [] and read(b"\xff" * 0x5000) == [] and read(bytes(0x5000)) == []
