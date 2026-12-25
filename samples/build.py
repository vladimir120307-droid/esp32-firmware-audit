"""Builds the two sample images again: python samples/build.py [before] [after]

Needs PlatformIO and: pip install platformio "esptool>=4.8,<5" esp-idf-nvs-partition-gen
The first build downloads the toolchains, which takes a while. All keys in the images are thrown away afterwards.
"""

from __future__ import annotations

import csv
import datetime as dt
import gzip
import os
import subprocess
import sys
import tempfile
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from cryptography.x509.oid import NameOID

HERE = Path(__file__).resolve().parent


def run(*command, **more) -> None:
    subprocess.run([str(c) for c in command], check=True, **more)


def esp(tool: str, *command) -> None:
    run(sys.executable, "-m", tool, *command)


def pio(name: str) -> Path:
    # The folder names of the machine that builds this are nobody's business. The sample shows someone else's.
    home = str(Path.home())
    maps = {f"-fmacro-prefix-map={h}=/home/emma" for h in (home, Path(home).as_posix())} if name == "before" else ()
    flags = " ".join(m.replace("\\", "\\\\") for m in sorted(maps))
    run(sys.executable, "-m", "platformio", "run", "-d", HERE / name, env=os.environ | {"PLATFORMIO_BUILD_FLAGS": flags})
    return HERE / name / ".pio" / "build" / name


def pem(key) -> bytes:
    return key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption())


def merge(target: Path, *parts) -> None:
    with tempfile.TemporaryDirectory() as tmp:
        raw = Path(tmp) / "flash.bin"
        esp("esptool", "--chip", "esp32", "merge_bin", "-o", raw, "--fill-flash-size", "4MB", *parts)
        data = raw.read_bytes()
    for name in {Path.home().name, os.environ.get("USERNAME") or os.environ.get("USER") or ""} - {""}:
        assert name.encode() not in data, f"the name “{name}” is in {target.name}"
    target.write_bytes(gzip.compress(data, 9, mtime=0))
    print(target, f"{target.stat().st_size / 1024:.0f} KB")


def before() -> None:
    key = ec.generate_private_key(ec.SECP256R1())
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Greenhouse Root CA")])
    start = dt.datetime(2019, 3, 1)
    ca = (
        x509.CertificateBuilder()
        .subject_name(name).issuer_name(name).public_key(key.public_key()).serial_number(1)
        .not_valid_before(start).not_valid_after(start.replace(year=2024))
        .add_extension(x509.BasicConstraints(ca=True, path_length=None), critical=True)
        .sign(key, hashes.SHA256())
    )  # fmt: skip
    header = "// Written by ../build.py, new with every build.\n#pragma once\n"
    for what, content in (("EXPIRED_CA", ca.public_bytes(serialization.Encoding.PEM)), ("DEVICE_KEY", pem(ec.generate_private_key(ec.SECP256R1())))):
        header += f'const char {what}[] = R"PEM({content.decode()})PEM";\n'
    (HERE / "before/src/made_up.h").write_text(header, encoding="utf-8")
    out = pio("before")
    arduino = Path.home() / ".platformio/packages/framework-arduinoespressif32/tools/partitions/boot_app0.bin"
    with tempfile.TemporaryDirectory() as tmp:
        # What the Wi-Fi driver writes once somebody has set the device up.
        rows = [
            ("nvs.net80211", "namespace", "", ""),
            ("opmode", "data", "u8", "3"),
            ("sta.ssid", "data", "hex2bin", (len("Emmas Garden").to_bytes(4, "little") + b"Emmas Garden".ljust(32, b"\0")).hex()),
            ("sta.pswd", "data", "hex2bin", b"sunflower-seeds".ljust(65, b"\0").hex()),
            ("ap.ssid", "data", "hex2bin", (len("Greenhouse-Setup").to_bytes(4, "little") + b"Greenhouse-Setup".ljust(32, b"\0")).hex()),
            ("ap.authmode", "data", "u8", "0"),
            ("greenhouse", "namespace", "", ""),
            ("mqtt_password", "data", "string", "tomatoes-2019"),
        ]
        table, nvs = Path(tmp) / "nvs.csv", Path(tmp) / "nvs.bin"
        with table.open("w", newline="", encoding="utf-8") as f:
            csv.writer(f).writerows([("key", "type", "encoding", "value"), *rows])
        esp("esp_idf_nvs_partition_gen", "generate", table, nvs, "0x5000")
        merge(
            HERE / "before.bin.gz",
            "0x1000", out / "bootloader.bin", "0x8000", out / "partitions.bin", "0x9000", nvs,
            "0xe000", arduino, "0x10000", out / "firmware.bin",
        )  # fmt: skip


def after() -> None:
    out = pio("after")
    with tempfile.TemporaryDirectory() as tmp:
        tmp = Path(tmp)
        (tmp / "key.pem").write_bytes(pem(rsa.generate_private_key(65537, 3072)))
        esp(
            "esptool", "--chip", "esp32", "elf2image", "--flash_mode", "dio", "--flash_freq", "40m", "--flash_size", "4MB",
            "--elf-sha256-offset", "0xb0", "--min-rev-full", "300", "--secure-pad-v2", "-o", tmp / "app.bin", out / "firmware.elf",
        )  # fmt: skip
        for name, source in (("app", tmp / "app.bin"), ("boot", out / "bootloader.bin")):
            esp("espsecure", "sign_data", "--version", "2", "--keyfile", tmp / "key.pem", "--output", tmp / f"{name}-signed.bin", source)
        merge(
            HERE / "after.bin.gz",
            "0x1000", tmp / "boot-signed.bin", "0xe000", out / "partitions.bin", "0x16000", out / "ota_data_initial.bin",
            "0x20000", tmp / "app-signed.bin",
        )  # fmt: skip


if __name__ == "__main__":
    for name in sys.argv[1:] or ("before", "after"):
        {"before": before, "after": after}[name]()
