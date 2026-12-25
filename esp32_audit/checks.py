"""What an assessor would ask about a firmware, one function per question.

Every check says what it saw in the image, the build folder or the fuses, and never more than that. The letters
in the third argument are the mechanisms of EN 18031-1, the last one points into Annex I of the Cyber Resilience Act.
"""

from __future__ import annotations

import datetime as dt
import re
from collections.abc import Callable, Iterator
from dataclasses import dataclass

from . import der, idf, nvs, secrets
from .flash import Firmware, Piece, Place, state
from .fuses import Fuses
from .idf import Version

FAIL, WARN, PASS, UNKNOWN = "fail", "warn", "pass", "unknown"
YEARS = 5  # the shortest support period the Cyber Resilience Act allows for most products


@dataclass(frozen=True)
class Result:
    id: str
    title: str
    en: str
    cra: str
    status: str
    found: str
    advice: str = ""
    places: tuple[Place, ...] = ()


@dataclass(frozen=True)
class Check:
    id: str
    title: str
    en: str
    cra: str
    run: Callable


CHECKS: list[Check] = []


def check(id: str, title: str, en: str, cra: str):
    def add(f: Callable) -> Callable:
        CHECKS.append(Check(id, title, en, cra, f))
        return f

    return add


class Subject:
    """A firmware, ready to be asked."""

    def __init__(self, fw: Firmware, fuses: Fuses | None, known: dict[str, str], today: dt.date):
        self.fw, self.fuses, self.known, self.today = fw, fuses, known, today
        self.pieces = fw.pieces()
        apps = len(fw.apps)
        self.app_pieces = self.pieces[:apps]
        self.boot_piece = self.pieces[apps] if fw.boot else None
        self.nvs: list[tuple[str, int, nvs.Entry]] = []
        for p in fw.partitions("nvs"):
            at, blob = fw.blobs.get(p.name, (0, b""))
            self.nvs += [(p.name, at, e) for e in nvs.read(blob)]

    def app_has(self, *marks: bytes) -> bool:
        return any(m in p.data for p in self.app_pieces for m in marks)

    def boot_has(self, *marks: bytes) -> bool | None:
        """None if there is no bootloader to look at."""
        return any(m in self.boot_piece.data for m in marks) if self.boot_piece else None

    def find(self, pattern, pieces: list[Piece] | None = None) -> Iterator[tuple[Place, re.Match]]:
        for p in self.pieces if pieces is None else pieces:
            for at, m in p.find(pattern):
                yield Place(p.name, at, ""), m

    def says(self, option: str):
        """A setting from sdkconfig, None if there is none to look at."""
        return self.fw.config.get(option)

    @property
    def versions(self) -> dict[str, list[str]]:
        out: dict[str, list[str]] = {}
        for name, img in self.fw.images():
            if img.idf:
                out.setdefault(img.idf, []).append(name)
        return out


def audit(fw: Firmware, fuses: Fuses | None = None, known: dict[str, str] | None = None, today=None) -> list[Result]:
    """Runs every check. `known` are secrets by name that must not turn up anywhere."""
    s = Subject(fw, fuses, known or {}, today or dt.date.today())
    out = []
    for c in CHECKS:
        if answer := c.run(s):
            status, found, *rest = answer
            advice = rest[0] if rest else ""
            places = tuple(rest[1]) if len(rest) > 1 else ()
            out.append(Result(c.id, c.title, c.en, c.cra, status, found, advice, places))
    return out


def _some(names, most: int = 4) -> str:
    names = list(dict.fromkeys(names))
    more = len(names) - most
    return ", ".join(names[:most]) + (f" and {more} more" if more > 0 else "")


def _place(place: Place, text: str) -> Place:
    return Place(place.piece, place.offset, text)


# Updates and what may run


@check("image", "The image is complete", "", "I (2)(f)")
def _(s: Subject):
    images = s.fw.images()
    bad = [Place(name, i.offset, p) for name, i in images for p in i.problems]
    if bad:
        return FAIL, "The image is damaged.", "Build or read it again first, the rest of this report may be wrong.", bad
    if images:
        return PASS, f"The checksums are right ({_some(n for n, _ in images)})."


@check("signature", "Firmware is signed", "SUM", "I (2)(f)")
def _(s: Subject):
    places, unsigned = [], []
    for name, i in s.fw.images():
        for x in i.signatures:
            text = f"{x.kind}, key {x.key[:16]}…" + ("" if x.valid else f": {x.why}")
            places.append(Place(name, i.offset + len(i.data), text))
            if not x.valid:
                return FAIL, f"The signature of the {name} is wrong: {x.why}.", "Sign it again after the last change.", places
        if not i.signatures:
            unsigned.append(name)
    if not s.fw.images():
        return None
    if not unsigned:
        if s.fuses and s.fuses.boot_keys:
            keys = {x.key for _, i in s.fw.images() for x in i.signatures}
            if not keys & set(s.fuses.boot_keys):
                return FAIL, "It is signed with a key that this chip doesn't accept, so it won't start.", "", places
        return PASS, f"Signed with {places[0].text.split(',')[0]}, and the signature is right.", "", places
    wanted = s.says("SECURE_BOOT") or s.boot_has(b"No valid bootloader signature blocks found")
    what = _some(unsigned)
    if wanted or (s.fuses and s.fuses.secure_boot):
        return FAIL, f"Secure Boot is meant to be on, but there is no signature on: {what}.", "Sign with espsecure."
    return (
        WARN,
        f"There is no signature on: {what}. Whoever gets at the flash or the update server can install their own.",
        "Turn on Secure Boot v2 (CONFIG_SECURE_BOOT). If only the connection protects your updates, write down why that is enough.",
    )


@check("secure-boot", "The chip refuses foreign firmware", "SUM", "I (2)(f)")
def _(s: Subject):
    if s.fuses:
        version = s.fuses.secure_boot
        if version == "v2":
            return PASS, "Secure Boot v2 is burnt into the chip."
        if version:
            return WARN, "The chip has the first Secure Boot, which has known weaknesses.", "Use chip revision 3 and Secure Boot v2."
        return FAIL, "Secure Boot is not burnt into this chip, it starts any firmware.", "Turn on CONFIG_SECURE_BOOT."
    if s.boot_has(b"No valid bootloader signature blocks found"):
        return UNKNOWN, "The bootloader switches Secure Boot on. Whether this chip has it, only its fuses tell.", FUSES
    if s.boot_has(b"") is None:
        return UNKNOWN, "That is decided by the bootloader and the fuses, neither is here.", FUSES
    return WARN, "The bootloader doesn't switch Secure Boot on.", "Turn on CONFIG_SECURE_BOOT."


FUSES = "Read them with: espefuse.py summary --format json > fuses.json, then add --fuses fuses.json"


@check("update", "There is a way to update", "SUM", "I (2)(c)")
def _(s: Subject):
    if not s.fw.table:
        return UNKNOWN, "The partition table is not in this file.", "Give me the build folder or an image of the whole flash."
    slots = [p for p in s.fw.table if p.type == 0 and p.kind != "test"]
    if len(slots) > 1:
        return PASS, f"There is room for a second firmware next to the running one ({_some(p.name for p in slots)})."
    return (
        WARN,
        "There is one app partition, so the device can't update itself over the air.",
        "Make room for ota_0 and ota_1. A cable counts only if your customers can really use it.",
    )


@check("update-address", "Updates come over a protected connection", "SUM", "I (2)(c)")
def _(s: Subject):
    open_ = s.app_has(b"because CONFIG_ESP_HTTPS_OTA_ALLOW_HTTP is set") or s.says("ESP_HTTPS_OTA_ALLOW_HTTP")
    bad, good = [], []
    for place, m in s.find(rb"\b(?:https?|ftp)://[\w.:%-]+/[^\s\0\"'<>\\)]+", s.app_pieces):
        if secrets.UPDATE.search(m[0]) and not secrets.HARMLESS.search(m[0].split(b"/")[2]):
            (good if m[0].startswith(b"https") else bad).append(_place(place, m[0].decode()))
    if bad:
        return (
            FAIL,
            "Firmware is fetched without encryption. Anyone on the way can swap it.",
            "Use https and check the server's certificate, or sign the firmware. Best do both.",
            bad,
        )
    if open_:
        return FAIL, "This build lets esp_https_ota fetch updates over plain http.", "Turn off CONFIG_ESP_HTTPS_OTA_ALLOW_HTTP."
    if good:
        return PASS, "The update address starts with https.", "", good
    return UNKNOWN, "There is no update address in the image."


@check("rollback", "A broken update goes back by itself", "SUM", "I (2)(h)")
def _(s: Subject):
    if len(s.fw.table) and len([p for p in s.fw.table if p.type == 0]) < 2:
        return None
    if s.fw.app and s.fw.app.app.get("name") == "arduino-lib-builder" and s.app_has(b"Rollback is not possible"):
        return (
            WARN,
            "The Arduino core reports that an update works before your own code has run.",
            "Write your own verifyRollbackLater() and confirm the version once it has reached the network.",
        )
    if s.says("BOOTLOADER_APP_ROLLBACK_ENABLE"):
        return PASS, "The bootloader returns to the old firmware if the new one doesn't report that it works."
    if s.says("BOOTLOADER_APP_ROLLBACK_ENABLE") is None and s.app_has(b"Rollback is not possible"):
        return PASS, "The app reports to the bootloader whether a new version works."
    if s.fw.config or s.app_has(b"esp_ota_ops"):
        return (
            WARN,
            "Nothing takes back an update that doesn't start or can't reach the network.",
            "Turn on CONFIG_BOOTLOADER_APP_ROLLBACK_ENABLE and confirm a new version once it works.",
        )
    return UNKNOWN, "The image doesn't show it."


@check("downgrade", "Old versions can't come back", "SUM", "I (2)(a)")
def _(s: Subject):
    if not s.fw.app or not s.fw.app.app:
        return None
    number = int(s.fw.app.app["secure_version"])
    if number or s.boot_has(b"anti rollback"):
        return PASS, f"Anti-rollback is on, this firmware has security version {number}."
    return (
        WARN,
        "An old version with known holes can be installed again.",
        "Turn on CONFIG_BOOTLOADER_APP_ANTI_ROLLBACK and raise the security version with each fix.",
    )


@check("version", "The image says which version it is", "", "II (1)")
def _(s: Subject):
    if not s.fw.app or not s.fw.app.app:
        return None
    a = s.fw.app.app
    if a["version"] in ("", "1") or a["version"].startswith("esp-idf:") or a["name"] == "arduino-lib-builder":
        return (
            WARN,
            "The app descriptor is the Arduino core's own, it doesn't name your product and its version."
            if a["name"] == "arduino-lib-builder"
            else f"The app descriptor names no version of your product, it says “{a['version']}”.",
            "Set PROJECT_VER. In an Arduino build the descriptor belongs to the core, so keep the version elsewhere "
            "and make sure a device in the field can tell it.",
        )
    return PASS, f"{a['name']} {a['version']}, built {a['built']}."


# Known holes


@check("support", "ESP-IDF still gets fixes", "GEC", "I (2)(a)")
def _(s: Subject):
    worst = None
    for said, names in s.versions.items():
        v = Version(said)
        place = [Place(names[0], None, f"ESP-IDF {said}")]
        if not v.end:
            now = UNKNOWN, f"ESP-IDF {said} is not a version I know.", "", place
        elif v.end < s.today:
            now = (
                FAIL,
                f"Support for ESP-IDF {v.branch} ended on {v.end:%d %b %Y}. New holes in it stay open.",
                "Move to a branch with support. An Arduino core brings its own ESP-IDF, so there it takes a newer core.",
                place,
            )
        elif v.end < s.today + dt.timedelta(days=365):
            now = WARN, f"Support for ESP-IDF {v.branch} ends on {v.end:%d %b %Y}.", "Plan the move to a newer branch now.", place
        else:
            now = PASS, f"ESP-IDF {v.branch} has support until {v.end:%d %b %Y}.", "", place
        if worst is None or _rank(now[0]) < _rank(worst[0]):
            worst = now
    return worst or (UNKNOWN, "The image doesn't say which ESP-IDF it was built with.") if s.fw.images() else None


def _rank(status: str) -> int:
    return (FAIL, WARN, UNKNOWN, PASS).index(status)


@check("fixes", "The latest bug fixes are in", "GEC", "I (2)(a)")
def _(s: Subject):
    old = {said: v for said in s.versions if (v := Version(said)).newer}
    if old:
        said, v = next(iter(old.items()))
        return (
            WARN,
            f"ESP-IDF {said} is not the last of its branch, {v.newer} is out.",
            f"Update to {v.newer}, that is meant to need no changes in your code.",
        )
    if any(Version(said).known for said in s.versions):
        return PASS, "It is the latest bug fix release of its branch."


@check("advisories", "No known holes in ESP-IDF", "GEC", "I (2)(a)")
def _(s: Subject):
    if not any(Version(said).known for said in s.versions):
        return None
    rows = advisories(s)
    here = [r for r in rows if r["here"]]
    rest = len(rows) - len(here)
    elsewhere = f" {rest} more concern parts I don't see in the image." if rest else ""
    late = max(Version(said).unassessed() for said in s.versions)
    silent = f" {late} advisories came out after support had ended and don't say whether this branch has the hole." if late else ""
    if here:
        places = [Place("", None, f"{r['severity']}: {r['title']}, {r['id']}" + (f", only {r['only']}" if r["only"] else ""), r["url"]) for r in here]
        sure = any(r["severity"] in ("critical", "high") and not r["only"] for r in here)
        return (
            FAIL if sure else WARN,
            f"{len(here)} published {'hole concerns' if len(here) == 1 else 'holes concern'} parts that are in this image.{elsewhere}{silent}",
            "Update ESP-IDF, or write down for each why it can't be used against your device.",
            places,
        )
    if late:
        return WARN, silent.strip() + elsewhere, "Move to a branch with support."
    return PASS, f"None of the published ones concerns this version and the parts I see.{elsewhere}"


def advisories(s: Subject) -> list[dict]:
    """The advisories this firmware's ESP-IDF still has, the serious ones first."""
    out = {}
    for said in s.versions:
        for a in Version(said).advisories():
            t = idf.topic(a)
            if t and t.chips and s.fw.chip not in t.chips:
                continue
            here = s.app_has(*t.signs) or bool(s.boot_has(*t.signs)) if t else False
            out[a["id"]] = a | {"here": here, "only": t.only if t else ""}
    return sorted(out.values(), key=lambda a: (not a["here"], idf.SEVERITIES.index(a["severity"]), a["id"]))


@check("certificates", "Certificates last as long as the product", "SCM", "I (2)(e)")
def _(s: Subject):
    gone, soon, weak, fine = [], [], [], []
    limit = s.today + dt.timedelta(days=365 * YEARS)
    for place, _, c in certificates(s):
        text = f"{c.subject}, valid until {c.ends:%d %b %Y}"
        bad = (0 < c.key_bits < 2048 and f"RSA-{c.key_bits}") or (not c.own and c.signed_with in ("MD5", "SHA-1") and c.signed_with)
        if c.ends < s.today:
            gone.append(_place(place, text))
        elif bad:
            weak.append(_place(place, f"{text}, weak: {bad}"))
        elif c.ends < limit:
            soon.append(_place(place, text))
        else:
            fine.append(_place(place, text))
    if gone:
        return (
            FAIL,
            "A certificate has expired. Connections that need it fail, or the firmware doesn't check it.",
            "Replace it. Espressif's certificate bundle (esp_crt_bundle) stays current with every update.",
            gone + weak + soon,
        )
    if weak:
        return WARN, "A certificate uses cryptography that is no longer accepted.", "Replace it.", weak + soon
    if soon:
        return WARN, f"A certificate runs out within {YEARS} years, before the support period can end.", "Plan how to replace it.", soon
    if fine:
        return PASS, f"All certificates are valid for at least {YEARS} more years.", "", fine


def certificates(s: Subject) -> Iterator[tuple[Place, bytes, der.Certificate]]:
    seen = set()
    for place, label, body in _encoded(s):
        if label == "CERTIFICATE" and body not in seen:
            seen.add(body)
            try:
                yield place, body, der.certificate(body)
            except der.BadDer:
                continue


def _encoded(s: Subject) -> Iterator[tuple[Place, str, bytes]]:
    """Every PEM block and every bare DER structure: place, label, content."""
    for place, m in s.find(der.PEM):
        for _, label, body in der.pem(m[0]):
            yield place, label, body
    for p in s.pieces:
        for at, label, body, _ in der.embedded(p.data):
            yield Place(p.name, p.offset + at, ""), label, body


# Secrets


@check("private-keys", "No private key in the image", "CCK", "I (2)(d)")
def _(s: Subject):
    found, seen = [], set()
    for place, label, body in _encoded(s):
        kind = der.is_private_key(body) or ("encrypted" if label == "ENCRYPTED PRIVATE KEY" else None)
        if kind and body not in seen:
            seen.add(body)
            found.append(_place(place, f"{kind} private key"))
    if found:
        return (
            FAIL,
            "Every device carries the same private key, and anyone with the update file has it too.",
            "Give each device its own key when it is made: in encrypted NVS, in the DS peripheral or in a secure element. "
            "Treat this one as public from now on.",
            found,
        )
    return PASS, "None found."


@check("tokens", "No access keys in the image", "CCK", "I (2)(d)")
def _(s: Subject):
    found = [_place(p, f"{name}: {secrets.masked(m[0])}") for name, rule in secrets.KEYS for p, m in s.find(rule)]
    for place, m in s.find(secrets.LOGIN):
        if m[2].lower() not in (b"pass", b"password", b"pwd", b"passwd", b"secret"):
            text = m[0].replace(m[2], b"***", 1) if m[1] != m[2] else m[0].split(b":")[0] + b"://***"
            found.append(_place(place, f"login in an address: {text.decode()}"))
    if found:
        return (
            FAIL,
            "Access keys are in the image. Whoever gets one firmware file gets them all.",
            "Revoke them, then let each device fetch its own when it is set up.",
            found,
        )
    return PASS, f"None of the {len(secrets.KEYS) + 1} kinds I know."


@check("known-secrets", "Your own secrets are not in the image", "CCK", "I (2)(d)")
def _(s: Subject):
    if not s.known:
        return UNKNOWN, "A password can look like any other word.", "List yours in a file, one NAME=value per line, and add --look-for"
    found = []
    for name, value in s.known.items():
        for how, raw in secrets.disguises(value):
            for p in s.pieces:
                if raw and (at := p.data.find(raw)) >= 0:
                    found.append(Place(p.name, p.offset + at, f"{name} {how}"))
    if found:
        return FAIL, f"{len({f.text.split()[0] for f in found})} of {len(s.known)} turned up.", "Take them out and change them.", found
    return PASS, f"None of your {len(s.known)}, neither plain nor in base64, hexadecimal or UTF-16."


@check("stored-secrets", "No passwords in readable storage", "SSM", "I (2)(e)")
def _(s: Subject):
    found, network = [], ""
    for part, at, e in s.nvs:
        value = e.value.strip(b"\0") if isinstance(e.value, bytes) else e.value
        if e.space == "nvs.net80211":
            if e.key == "sta.ssid" and isinstance(value, bytes):
                network = value[1:].strip(b"\0").decode("utf-8", "replace")
            if e.key not in ("sta.pswd", "ap.passwd"):
                continue
        elif not secrets.SECRET_NAME.search(e.key):
            continue
        if isinstance(value, (bytes, str)) and value:
            found.append(Place(part, at + e.offset, f"{e.space}/{e.key}, {secrets.masked(value)}"))
    if found:
        where = f" One of them opens the Wi-Fi “{network}”." if network else ""
        return (
            FAIL,
            f"The NVS partition gives away {len(found)} {'secret' if len(found) == 1 else 'secrets'} to anyone who reads the flash.{where}",
            "Turn on NVS encryption (CONFIG_NVS_ENCRYPTION). Never ship an image with your own network in it.",
            found,
        )
    parts = [s.fw.blobs[p.name][1] for p in s.fw.partitions("nvs") if p.name in s.fw.blobs]
    if not parts:
        return UNKNOWN, "The contents of the NVS partition are not in this file."
    if all(state(p) == "scrambled" for p in parts):
        return PASS, "The NVS partition is encrypted."
    return PASS, "The NVS partition is empty." if all(state(p) == "empty" for p in parts) else "Nothing in NVS looks like one."


@check("nvs-encryption", "Stored settings are encrypted", "SSM", "I (2)(e)")
def _(s: Subject):
    if s.app_has(b"Could not find HMAC key in configured eFuse block"):
        return PASS, "The key for NVS comes from the chip's own HMAC key."
    keys = s.fw.partitions("nvs_keys")
    if any(not k.encrypted for k in keys):
        return FAIL, "The partition with the NVS keys is not marked as encrypted.", "Add the flag “encrypted” to nvs_keys."
    if keys and s.says("NVS_ENCRYPTION") is not False:
        return PASS, "The partition table has a protected place for the NVS keys."
    if s.fw.partitions("nvs") or s.fw.config:
        return (
            WARN,
            "Wi-Fi password and settings lie in the flash as they are. Flash encryption alone doesn't cover NVS.",
            "Turn on CONFIG_NVS_ENCRYPTION and add an nvs_keys partition, or use the HMAC scheme on newer chips.",
        )
    return UNKNOWN, "The partition table is not in this file."


@check("flash-encryption", "The flash is encrypted", "SSM", "I (2)(e)")
def _(s: Subject):
    advice = "Turn on CONFIG_SECURE_FLASH_ENC_ENABLED in release mode."
    if s.fuses:
        mode = s.fuses.flash_encryption
        if mode == "release":
            return PASS, "Flash encryption is burnt into the chip, in release mode."
        if mode:
            return FAIL, "Flash encryption is in development mode, the serial port still takes new firmware.", advice
        return FAIL, "This chip doesn't encrypt its flash. Code, keys and passwords can be read with a clip.", advice
    if s.says("SECURE_FLASH_ENCRYPTION_MODE_DEVELOPMENT") or s.app_has(b"Flash encryption mode is DEVELOPMENT (not"):
        return FAIL, "The firmware asks for flash encryption in development mode, which leaves a way in.", advice
    if s.says("SECURE_FLASH_ENC_ENABLED") or any(True for _ in s.find(rb"app is (?:configured|set) for RELEASE", s.app_pieces)):
        return PASS, "The firmware asks for flash encryption in release mode. The fuses show whether the chip has it.", FUSES
    if s.boot_has(b"Generating new flash encryption key"):
        return UNKNOWN, "The bootloader switches flash encryption on, but the mode doesn't show.", FUSES
    if s.fw.config or s.boot_piece:
        return WARN, "The bootloader doesn't switch flash encryption on. The flash can be read with a clip.", advice
    return UNKNOWN, "That is decided by the bootloader and the fuses, neither is here.", FUSES


@check("core-dumps", "Crashes don't write secrets to the flash", "SSM", "I (2)(e)")
def _(s: Subject):
    dumps = s.fw.partitions("coredump")
    writes = s.says("ESP_COREDUMP_ENABLE_TO_FLASH")
    if writes is None:
        writes = any(True for _ in s.find(rb"Core dump flash config is corrupted|core_dump_flash\.c", s.app_pieces))
    if not writes or (s.fw.table and not dumps):
        return (PASS, "Memory is not written to the flash after a crash.") if s.fw.apps else None
    if dumps and all(d.encrypted for d in dumps):
        return PASS, "Crash dumps go to an encrypted partition."
    return (
        WARN,
        "After a crash the memory goes to the flash as it is, with keys and passwords.",
        "Mark the coredump partition as encrypted, or turn crash dumps off for the release.",
    )


# Connections


@check("clear-text", "Data travels encrypted", "SCM", "I (2)(e)")
def _(s: Subject):
    found = {}
    for place, m in s.find(secrets.URL):
        if not secrets.HARMLESS.search(m[2]) and not (secrets.UPDATE.search(m[0]) and m[1] in (b"http", b"ftp")):
            found.setdefault(m[0], _place(place, re.sub(rb"//[^/@]*@", b"//***@", m[0]).decode()))
    if found:
        return (
            WARN,
            f"There {'is an address' if len(found) == 1 else f'are {len(found)} addresses'} without encryption in the image.",
            "Use https, mqtts or wss, or write down why nothing in there needs protection.",
            found.values(),
        )
    return PASS, "There is no http, mqtt, ws, ftp or coap address in the image."


@check("server-check", "The server has to prove who it is", "SCM", "I (2)(d)")
def _(s: Subject):
    advice = "Give the client the CA certificate or esp_crt_bundle_attach, and turn the option off."
    if s.says("ESP_TLS_SKIP_SERVER_CERT_VERIFY"):
        return FAIL, "CONFIG_ESP_TLS_SKIP_SERVER_CERT_VERIFY is on: any server will do.", advice
    if s.app_has(b"No server verification option set"):
        return PASS, "This build of esp-tls refuses connections to a server that it can't check."
    if s.app_has(b"mbedtls_ssl_conf_alpn_protocols returned", b"Failed to set client configurations"):
        return FAIL, "esp-tls was built to accept any server (CONFIG_ESP_TLS_SKIP_SERVER_CERT_VERIFY).", advice
    return UNKNOWN, "The image doesn't show it.", "Look for setInsecure() in the sources, in Arduino code it leaves no trace."


@check("ciphers", "No outdated cryptography", "CRY", "I (2)(e)")
def _(s: Subject):
    names = sorted({m[0].decode() for _, m in s.find(rb"TLS-[A-Z0-9-]*(?:RC4|DES|NULL|EXPORT|MD5)[A-Z0-9-]*")})
    if names:
        return (
            WARN,
            f"TLS in this firmware still offers {_some(names, 2)}.",
            "Turn off CONFIG_MBEDTLS_DES_C, CONFIG_MBEDTLS_ARC4 and the RSA key exchange without forward secrecy.",
        )
    if s.app_has(*idf.SIGNS["mbedtls"]):
        return PASS, "The list of TLS ciphers has none with RC4, DES or MD5."
    return UNKNOWN, "There is no list of ciphers in the image."


@check("open-wifi", "Its own Wi-Fi needs a password", "ACM", "I (2)(d)")
def _(s: Subject):
    wifi = {e.key: e.value for _, _, e in s.nvs if e.space == "nvs.net80211"}
    if wifi.get("opmode") in (2, 3) and isinstance(wifi.get("ap.ssid"), bytes):
        name = wifi["ap.ssid"][4:].strip(b"\0").decode("utf-8", "replace")
        if wifi.get("ap.authmode") == 0:
            return FAIL, f"The device opens the Wi-Fi “{name}” without a password.", "Use WPA2 or WPA3 and a password of its own."
        return PASS, f"The device's own Wi-Fi “{name}” has a password."
    return UNKNOWN, "The image doesn't show it.", "Check softAP() or wifi_config_t.ap in the sources."


# Doors and leaks


@check("debug-ports", "Debug ports are closed", "GEC", "I (2)(j)")
def _(s: Subject):
    if not s.fuses:
        return UNKNOWN, "That is burnt into the chip and doesn't show in the image.", FUSES
    if doors := s.fuses.open_doors:
        return (
            WARN if s.fuses.flash_encryption == "release" else FAIL,
            f"Still open on this chip: {_some(doors)}.",
            "Burn the fuses that close them before the device leaves the house.",
        )
    return PASS, "JTAG and the serial download mode are closed."


@check("crash-debugger", "No debugger after a crash", "GEC", "I (2)(j)")
def _(s: Subject):
    if s.app_has(b"Entering gdb stub now") or s.says("ESP_SYSTEM_PANIC_GDBSTUB") or s.says("ESP_SYSTEM_GDBSTUB_RUNTIME"):
        return (
            FAIL,
            "After a crash the serial port offers a debugger that reads all memory.",
            "Set CONFIG_ESP_SYSTEM_PANIC to reboot.",
        )
    return (PASS, "The device restarts after a crash.") if s.fw.apps else None


@check("stack-guard", "Stack overflows are caught", "GEC", "I (2)(k)")
def _(s: Subject):
    if not s.fw.apps:
        return None
    if s.app_has(b"Stack smashing protect failure"):
        return PASS, "The compiler's stack protection is on."
    return (
        WARN,
        "The compiler's stack protection is off. It is off by default in ESP-IDF.",
        "Set CONFIG_COMPILER_STACK_CHECK_MODE to strong, it costs a few kilobytes.",
    )


LOGGED = re.compile(rb"(?i)[^\0\n<>{}]{0,80}(?:passw(?:or)?d|passphrase|pwd|psk|secret|token|api.?key)[^\0\n<>{}%]{0,12}%[-\d.]*s[^\0\n]{0,30}")
LOG = re.compile(rb"^(?:\x1b\[[\d;]*m)?[EWIDV] \(%l?[ud]\) %s: |^\[%6u\]\[")


@check("log", "The log keeps secrets", "SSM", "I (2)(e)")
def _(s: Subject):
    found = {}
    for place, m in s.find(LOGGED, s.app_pieces):
        line = m[0]
        # The Arduino core brings one of these itself, printed only at the highest log level.
        if b"Provisioned Credentials" in line or re.match(rb"V \(|\[%6u\]\[V", line):
            continue
        if re.search(rb"=%[-\d.]*s&|&[\w-]+=%", line):  # the body of a web form
            continue
        if LOG.search(line) or re.search(rb"[:=]\s*%[-\d.]*s", line):
            found.setdefault(line, _place(place, line.decode("utf-8", "replace").strip()))
    level = s.says("LOG_DEFAULT_LEVEL")
    loud = level is not None and int(level) >= 4
    if found:
        return (
            WARN,
            "The firmware has texts that print passwords or tokens.",
            "Remove them. The serial port is the first thing an attacker looks at.",
            found.values(),
        )
    if loud:
        return WARN, "The log level is debug or higher.", "Set CONFIG_LOG_DEFAULT_LEVEL to warning for the release."
    return (PASS, "No text in the app prints one.") if s.fw.apps else None


NOBODY = re.compile(rb"^(?:runner\w*|build\w*|user|admin|root|jenkins|ubuntu|vagrant|docker|circleci|gitlab.*|vsts|public|shared)$", re.I)


@check("build-paths", "No names from the build machine", "", "I (2)(j)")
def _(s: Subject):
    names = {}
    for place, m in s.find(rb"(?:/home/|/Users/|[A-Za-z]:[\\/]+Users[\\/]+)([\w .-]{2,32})[\\/][^\0\s:]*"):
        if not NOBODY.match(m[1]):
            names.setdefault(m[1], _place(place, m[0].decode()))
    if names:
        return (
            WARN,
            f"Folder names show who built it: {_some(n.decode() for n in names)}.",
            "Turn on CONFIG_APP_REPRODUCIBLE_BUILD, or pass -fmacro-prefix-map to the compiler.",
            names.values(),
        )
    return (PASS, "The image holds no personal folder names.") if s.fw.apps else None


@check("test-app", "No factory test left behind", "GEC", "I (2)(j)")
def _(s: Subject):
    if tests := s.fw.partitions("test"):
        return (
            WARN,
            f"The partition table still has a test app ({_some(t.name for t in tests)}) that a pin can start.",
            "Take it out of the release, or make sure CONFIG_BOOTLOADER_APP_TEST is off.",
        )
