"""Two real builds of the same device. samples/build.py makes them."""

import datetime as dt
from pathlib import Path

import pytest

from esp32_audit import report
from esp32_audit.checks import audit
from esp32_audit.flash import load

SAMPLES = Path(__file__).resolve().parent.parent / "samples"
TODAY = dt.date(2026, 12, 24)


def ids(results, status):
    return {r.id for r in results if r.status == status}


def test_before():
    fw = load(SAMPLES / "before.bin.gz")
    results = audit(fw, today=TODAY)
    assert fw.chip == "ESP32" and fw.app.idf.startswith("v4.4.7") and len(fw.apps) == 1
    assert ids(results, "fail") == {"update-address", "support", "certificates", "private-keys", "tokens", "stored-secrets", "open-wifi"}
    assert {"signature", "secure-boot", "rollback", "downgrade", "clear-text", "log", "build-paths", "flash-encryption"} <= ids(results, "warn")
    (wifi,) = [r for r in results if r.id == "stored-secrets"]
    assert report.headline(fw) == "before.bin.gz, ESP32, ESP-IDF v4.4.7-dirty"  # the name in there is the Arduino core's
    assert "Emmas Garden" in wifi.found and not any("sunflower" in p.text for r in results for p in r.places)


def test_after():
    fw = load(SAMPLES / "after.bin.gz")
    results = audit(fw, today=TODAY)
    assert [(n, s.kind, s.valid) for n, i in fw.images() for s in i.signatures] == [("app", "RSA-3072", True), ("bootloader", "RSA-3072", True)]
    assert not ids(results, "fail") and not ids(results, "warn")


@pytest.mark.parametrize("name", ["before", "after"])
def test_same_facts_as_esptool(name, tmp_path):
    from esptool.bin_image import LoadFirmwareImage

    fw = load(SAMPLES / f"{name}.bin.gz")
    for _, i in fw.images():
        (tmp_path / "part.bin").write_bytes(fw.data[i.offset :])
        theirs = LoadFirmwareImage("esp32", str(tmp_path / "part.bin"))
        assert [(s.addr, len(s.data)) for s in theirs.segments] == [(a, n) for a, _, n in i.segments]
        assert theirs.checksum == theirs.calculate_checksum() and not i.problems
