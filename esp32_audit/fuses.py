"""What is burnt into the chip, from `espefuse.py summary --format json`. The image says what the firmware wants,
the fuses say what the chip enforces."""

from __future__ import annotations

import json
from dataclasses import dataclass


@dataclass(frozen=True)
class Fuses:
    values: dict

    @classmethod
    def read(cls, text: str) -> Fuses:
        """espefuse prints a few lines before the JSON unless it was told to write a file."""
        start = text.find("{")
        if start < 0:
            raise ValueError("no JSON from espefuse in here")
        data = json.loads(text[start:])
        if not any(k in data for k in ("SECURE_BOOT_EN", "ABS_DONE_1", "ABS_DONE_0")):
            raise ValueError("this is not a fuse summary from espefuse")
        return cls({k: v.get("value") for k, v in data.items()})

    def on(self, *names: str) -> bool:
        return any(_true(self.values.get(n)) for n in names)

    def has(self, *names: str) -> bool:
        return any(n in self.values for n in names)

    @property
    def secure_boot(self) -> str:
        """The version of Secure Boot the chip enforces, or nothing."""
        if self.on("SECURE_BOOT_EN", "ABS_DONE_1"):
            return "v2"
        return "v1" if self.on("ABS_DONE_0") else ""

    @property
    def flash_encryption(self) -> str:
        """release, development or nothing. An odd number of set bits switches it on."""
        name = "FLASH_CRYPT_CNT" if "FLASH_CRYPT_CNT" in self.values else "SPI_BOOT_CRYPT_CNT"
        value = self.values.get(name, 0)
        if isinstance(value, str):  # espefuse spells out the small field of newer chips
            count = {"Disable": 0, "Enable": 1}.get(value)
            if count is None:
                digits = value.strip("0bx")
                count = digits.count("1")
        else:
            count = bin(value).count("1")
        if count % 2 == 0:
            return ""
        closed = self.on("DIS_DOWNLOAD_MANUAL_ENCRYPT", "DISABLE_DL_ENCRYPT")
        return "release" if closed else "development"

    @property
    def open_doors(self) -> list[str]:
        """Debug ports that still work."""
        out = []
        if self.has("JTAG_DISABLE") and not self.on("JTAG_DISABLE"):
            out.append("JTAG")
        if self.has("DIS_PAD_JTAG", "HARD_DIS_JTAG") and not self.on("DIS_PAD_JTAG", "HARD_DIS_JTAG"):
            out.append("JTAG on the pins")
        if self.has("DIS_USB_JTAG") and not self.on("DIS_USB_JTAG"):
            out.append("JTAG over USB")
        if not self.on("UART_DOWNLOAD_DIS", "DIS_DOWNLOAD_MODE", "ENABLE_SECURITY_DOWNLOAD"):
            out.append("serial download mode without limits")
        return out

    @property
    def boot_keys(self) -> list[str]:
        """Digests of the public keys the chip accepts."""
        out = []
        if self.on("ABS_DONE_1"):
            out.append(self.values.get("BLOCK2"))
        for i in range(6):
            if str(self.values.get(f"KEY_PURPOSE_{i}", "")).startswith("SECURE_BOOT_DIGEST"):
                out.append(self.values.get(f"BLOCK_KEY{i}"))
        return [k.replace(" ", "").lower() for k in out if isinstance(k, str) and "?" not in k]


def _true(value) -> bool:
    return value is True or (isinstance(value, int) and value != 0)
