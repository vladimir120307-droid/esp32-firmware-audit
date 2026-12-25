"""What is known about each ESP-IDF release: support, fixes, third-party parts. Data in idf.json."""

from __future__ import annotations

import datetime as dt
import json
import re
from dataclasses import dataclass
from functools import cached_property
from importlib import resources

DATA = json.loads(resources.files(__package__).joinpath("idf.json").read_text(encoding="utf-8"))

# Texts that are in the image if the part is, whether log output is on or not. A few come from Espressif's
# closed Wi-Fi libraries, which keep their messages in any build.
SIGNS = {
    "freertos": (b"\0IDLE\0", b"\0ipc0\0", b"\0Tmr Svc\0"),
    "lwip": (b"\0tiT\0",),
    "wpa_supplicant": (b"sta.pswd",),
    "mbedtls": (b"TLS-ECDHE-", b"-----BEGIN EC PRIVATE KEY-----"),
    "http parser": (b"\0httpd\0", b"HTTP Client/1."),
    "apache mynewt nimble": (b"nimble_host",),
    "openthread component": (b"OPENTHREAD/", b"openthread-esp32"),
    "fatfs": (b"\0FAT32", b"\0vfs_fat"),
    "protobuf-c": (b"protocomm",),
}
NAMES = {
    "freertos": "FreeRTOS",
    "lwip": "lwIP",
    "mbedtls": "Mbed TLS",
    "http parser": "http_parser",
    "apache mynewt nimble": "NimBLE",
    "openthread component": "OpenThread",
    "fatfs": "FatFs",
}


@dataclass(frozen=True)
class Topic:
    """When an advisory about this part concerns an image."""

    signs: tuple[bytes, ...]
    only: str = ""  # a condition that the image doesn't show
    chips: tuple[str, ...] = ()  # empty means all


TEE = ("ESP32-C5", "ESP32-C6", "ESP32-C61", "ESP32-H2")
CLASSIC = Topic((b"BTC_TASK", b"BTU_TASK"), "if Bluetooth Classic is used", ("ESP32",))
TOPICS = {  # by the name Espressif gives the part, or by the number of the advisory
    "esp_tee": Topic((b"esp_tee",), chips=TEE),
    "ESP-BLE-MESH": Topic((b"mesh_adv_task",)),
    "OpenThread Border Router": Topic(SIGNS["openthread component"], "if it is a border router"),
    "Bluetooth Stack": CLASSIC,
    "CVE-2025-64342": Topic((b"\0btController\0",), chips=("ESP32",)),
    "esp_driver_jpeg": Topic((b"jpeg.decoder",), "if it decodes pictures from outside", ("ESP32-P4",)),
    "ESP_DRIVER_JPEG": Topic((b"jpeg.decoder",), "if it decodes pictures from outside", ("ESP32-P4",)),
    "lwIP DNS": Topic(SIGNS["lwip"], "if CONFIG_LWIP_DNS_MAX_HOST_IP was raised above 1"),
    "lwIP DHCP Server": Topic((b"dhcps: Illegal subnet mask",), "if the device opens its own Wi-Fi"),
    "Protocomm BLE": Topic((b"protocomm_ble", b"protocomm_nimble"), "if it is set up over Bluetooth"),
    "ESP HTTP Server": Topic((b"Sec-WebSocket-Protocol",), "if its web server has WebSockets"),
    "wpa_supplicant": Topic((b"WFA-SimpleConfig-Enrollee",), "if WPS is used"),
    "ESP-NOW": Topic((b"espnow [version: ",)),
    "ESPTouch v2": Topic((b"Smartconfig type is not ESP_TOUCH_V2",), "if it is set up with ESPTouch v2"),
    "ESP-IDF": Topic((b"anti rollback",), "if anti-rollback is on"),
}
SEVERITIES = ("critical", "high", "medium", "low")


@dataclass(frozen=True)
class Version:
    """An ESP-IDF version as the image states it, such as v5.1.4-972-g632e0c2a9f-dirty."""

    said: str

    @cached_property
    def numbers(self) -> tuple[int, int, int] | None:
        m = re.match(r"v?(\d+)\.(\d+)(?:\.(\d+))?", self.said)
        return (int(m[1]), int(m[2]), int(m[3] or 0)) if m else None

    @property
    def branch(self) -> str:
        return "{}.{}".format(*self.numbers) if self.numbers else ""

    @property
    def short(self) -> str:
        """The way Espressif writes it: 5.4, 5.4.1."""
        n = self.numbers or ()
        return ".".join(map(str, n[:2] if len(n) == 3 and n[2] == 0 else n))

    @property
    def later(self) -> bool:
        """Built from a commit after the release, so newer fixes may be in."""
        return bool(re.search(r"-\d+-g[0-9a-f]{6,}", self.said))

    @property
    def known(self) -> dict:
        return DATA["branches"].get(self.branch, {})

    @property
    def end(self) -> dt.date | None:
        return dt.date.fromisoformat(self.known["end"]) if self.known else None

    @property
    def newer(self) -> str | None:
        """The latest bug fix release of the same branch, if this isn't it."""
        latest = self.known.get("latest")
        return latest if latest and _numbers(latest) > self.numbers else None

    def advisories(self) -> list[dict]:
        """Published holes that this version still has."""
        out = []
        for a in DATA["advisories"]:
            fixed = a["fixed"].get(self.branch)
            if fixed and self.numbers < _numbers(fixed):
                out.append(a | {"fixed_in": fixed})
        return out

    def unassessed(self) -> int:
        """Advisories published after support for this branch had ended, which don't mention it."""
        end = self.known.get("end")
        return sum(a["published"] > end and self.branch not in a["fixed"] for a in DATA["advisories"]) if end else 0

    def parts(self) -> dict[str, tuple[str, str]]:
        """Third-party parts of this release: name to version and CPE."""
        out = {}
        for name, p in DATA["parts"].items():
            if version := p["versions"].get(self.short):
                out[name] = (version, p["cpe"].replace("{}", version, 1))
        return out


def _numbers(version: str) -> tuple[int, ...]:
    v = tuple(int(n) for n in version.split("."))
    return v + (0,) * (3 - len(v))


def topic(advisory: dict) -> Topic | None:
    return TOPICS.get(advisory["id"]) or TOPICS.get(advisory["part"])
