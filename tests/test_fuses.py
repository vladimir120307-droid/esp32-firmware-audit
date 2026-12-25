"""The fuses come from espefuse itself, which can pretend to have a chip."""

import pytest

from esp32_audit.fuses import Fuses


@pytest.fixture(scope="module")
def chip(espressif, tmp_path_factory):
    def make(kind: str, *burn: list) -> Fuses:
        file = tmp_path_factory.mktemp("fuses") / "fuses.bin"
        base = ("espefuse", "--chip", kind, "--virt", "--path-efuse-file", file, "--do-not-confirm")
        for command in burn:
            espressif(*base, *command)
        return Fuses.read(espressif(*base, "summary", "--format", "json"))

    return make


@pytest.mark.parametrize("kind", ["esp32", "esp32s3", "esp32c3"])
def test_a_new_chip_is_open(chip, kind):
    f = chip(kind)
    assert f.secure_boot == "" and f.flash_encryption == "" and f.boot_keys == [] and len(f.open_doors) >= 2


def test_esp32(chip):
    development = chip("esp32", ["burn_efuse", "FLASH_CRYPT_CNT", "1"])
    assert development.flash_encryption == "development"
    release = chip(
        "esp32",
        ["burn_efuse", "ABS_DONE_1", "1", "FLASH_CRYPT_CNT", "127", "DISABLE_DL_ENCRYPT", "1", "JTAG_DISABLE", "1", "UART_DOWNLOAD_DIS", "1"],
    )
    assert release.secure_boot == "v2" and release.flash_encryption == "release" and release.open_doors == []
    assert chip("esp32", ["burn_efuse", "ABS_DONE_0", "1"]).secure_boot == "v1"
    assert chip("esp32", ["burn_efuse", "FLASH_CRYPT_CNT", "3"]).flash_encryption == ""  # two bits switch it off again


def test_esp32s3(chip, tmp_path):
    digest = bytes(range(32))
    (tmp_path / "digest.bin").write_bytes(digest)
    assert chip("esp32s3", ["burn_efuse", "SPI_BOOT_CRYPT_CNT", "1"]).flash_encryption == "development"
    release = chip(
        "esp32s3",
        ["burn_key", "BLOCK_KEY0", tmp_path / "digest.bin", "SECURE_BOOT_DIGEST0"],
        ["burn_efuse", "SECURE_BOOT_EN", "1", "SPI_BOOT_CRYPT_CNT", "7", "DIS_DOWNLOAD_MANUAL_ENCRYPT", "1"],
        ["burn_efuse", "DIS_PAD_JTAG", "1", "DIS_USB_JTAG", "1", "ENABLE_SECURITY_DOWNLOAD", "1"],
    )
    assert release.secure_boot == "v2" and release.flash_encryption == "release" and release.open_doors == []
    assert release.boot_keys == [digest.hex()]


@pytest.mark.parametrize("text", ["", "no fuses", "{}", '{"MAC": {"value": "x"}}', "{broken"])
def test_not_a_summary(text):
    with pytest.raises(ValueError):
        Fuses.read(text)
