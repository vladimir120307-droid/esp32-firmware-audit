import datetime as dt

import pytest
from cryptography.hazmat.primitives import serialization as s
from make import TWO_SLOTS, app, boot, device
from test_der import P256, certificate

from esp32_audit.checks import CHECKS, audit
from esp32_audit.flash import read
from esp32_audit.fuses import Fuses
from esp32_audit.secrets import KEYS

TODAY = dt.date(2026, 12, 24)
ONE_SLOT = (("nvs", "nvs", 0x9000, 0x5000), ("factory", "factory", 0x10000, 0x20000))
SECURE = b"No valid bootloader signature blocks found"
ENCRYPT = b"Generating new flash encryption key"
KEY = P256.private_bytes(s.Encoding.PEM, s.PrivateFormat.TraditionalOpenSSL, s.NoEncryption())


def ask(id: str, data: bytes, fuses=None, known=None, **config):
    fw = read(data)
    fw.config = config
    found = [r for r in audit(fw, fuses and Fuses(fuses), known, TODAY) if r.id == id]
    return found[0] if found else None


def pem(ends: dt.datetime) -> bytes:
    return certificate(ends=ends).public_bytes(s.Encoding.PEM)


def rows(*changed):
    return tuple(changed) + tuple(r for r in TWO_SLOTS if r[0] not in [c[0] for c in changed])


# What the check is called, the firmware, what it has to say, and a word that has to be in the answer.
CASES = [
    ("image", device(app()), "pass", "app"),
    ("image", device(app()[:-1] + b"\0"), "fail", "damaged"),
    ("signature", device(app()), "warn", "no signature"),
    ("signature", device(app(), boot(SECURE)), "fail", "meant to be on"),
    ("secure-boot", app(), "unknown", "fuses"),
    ("secure-boot", device(app()), "warn", "doesn't switch"),
    ("secure-boot", device(app(), boot(SECURE)), "unknown", "only its fuses"),
    ("update", app(), "unknown", "partition table"),
    ("update", device(app()), "pass", "ota_0"),
    ("update", device(app(), rows=ONE_SLOT), "warn", "one app partition"),
    ("update-address", app(b"http://a.shop/firmware.bin"), "fail", "without encryption"),
    ("update-address", app(b"https://a.shop/firmware.bin"), "pass", "https"),
    ("update-address", app(b"because CONFIG_ESP_HTTPS_OTA_ALLOW_HTTP is set"), "fail", "plain http"),
    ("update-address", app(b"http://192.168.4.1/update"), "unknown", "no update address"),
    ("rollback", device(app(b"esp_ota_ops")), "warn", "Nothing takes back"),
    ("rollback", device(app(b"Rollback is not possible, do not have any suitable apps in slots")), "pass", ""),
    ("rollback", device(app(b"Rollback is not possible", name="arduino-lib-builder")), "warn", "Arduino"),
    ("rollback", device(app(), rows=ONE_SLOT), None, ""),
    ("downgrade", app(), "warn", "old version"),
    ("downgrade", app(secure=3), "pass", "version 3"),
    ("version", app(), "pass", "2.4.0"),
    ("version", app(version="1"), "warn", "no version"),
    ("version", app(name="arduino-lib-builder", version="esp-idf: v4.4.7 38eeba213a"), "warn", "Arduino"),
    ("support", app(idf="v4.4.7"), "fail", "26 Jul 2024"),
    ("support", app(idf="v5.3.6"), "warn", "25 Jan 2027"),
    ("support", app(idf="v6.1.1"), "pass", "2029"),
    ("support", app(idf="v5.5.6-dirty"), "pass", "2028"),
    ("support", app(idf="HEAD-HASH"), "unknown", "HEAD-HASH"),
    ("fixes", app(idf="v5.5.1"), "warn", "5.5"),
    ("fixes", app(idf="v6.1.1"), "pass", ""),
    ("advisories", app(b"mesh_adv_task", idf="v5.3.1"), "fail", "published"),
    ("advisories", app(b"Sec-WebSocket-Protocol", idf="v5.3.1"), "warn", "published"),
    ("advisories", app(idf="v6.1.1"), "pass", ""),
    ("certificates", app(), None, ""),
    ("certificates", app(pem(dt.datetime(2024, 1, 31))), "fail", "expired"),
    ("certificates", app(pem(dt.datetime(2029, 1, 31))), "warn", "5 years"),
    ("certificates", app(pem(dt.datetime(2040, 1, 31))), "pass", "5 more"),
    ("private-keys", app(KEY), "fail", "same private key"),
    ("private-keys", app(P256.private_bytes(s.Encoding.DER, s.PrivateFormat.PKCS8, s.NoEncryption())), "fail", "same private key"),
    ("private-keys", app(b"-----BEGIN EC PRIVATE KEY-----", b"-----END EC PRIVATE KEY-----"), "pass", "None"),
    ("tokens", app(), "pass", ""),
    ("tokens", app(b"mqtt://garden:tomatoes@broker.shop"), "fail", "Access keys"),
    ("tokens", app(b"mqtt://user:password@broker.shop"), "pass", ""),
    ("clear-text", app(b"http://reports.shop/v1"), "warn", "is an address"),
    ("clear-text", app(b"mqtt://garden:tomatoes@broker.shop"), "warn", "is an address"),
    ("clear-text", app(b"http://www.w3.org/2000/svg", b"http://192.168.4.1/", b"https://reports.shop"), "pass", ""),
    ("server-check", app(b"No server verification option set"), "pass", ""),
    ("server-check", app(b"mbedtls_ssl_conf_alpn_protocols returned -0x%04X"), "fail", "any server"),
    ("server-check", app(), "unknown", ""),
    ("ciphers", app(b"TLS-ECDHE-RSA-WITH-AES-128-GCM-SHA256", b"TLS-RSA-WITH-3DES-EDE-CBC-SHA"), "warn", "3DES"),
    ("ciphers", app(b"TLS-ECDHE-RSA-WITH-AES-128-GCM-SHA256"), "pass", ""),
    ("nvs-encryption", app(), "unknown", ""),
    ("nvs-encryption", device(app()), "warn", "as they are"),
    ("nvs-encryption", device(app(), rows=(*TWO_SLOTS, ("keys", "nvs_keys", 0x30000, 0x1000, True))), "pass", "protected"),
    ("nvs-encryption", device(app(), rows=(*TWO_SLOTS, ("keys", "nvs_keys", 0x30000, 0x1000))), "fail", "not marked"),
    ("flash-encryption", app(), "unknown", ""),
    ("flash-encryption", device(app()), "warn", "doesn't switch"),
    ("flash-encryption", device(app(), boot(ENCRYPT)), "unknown", "mode"),
    ("flash-encryption", app(b"Flash encryption mode is DEVELOPMENT (not secure)"), "fail", "development"),
    ("core-dumps", device(app(), rows=(*TWO_SLOTS, ("core", "coredump", 0x30000, 0x4000))), "pass", "not written"),
    ("core-dumps", device(app(b"Core dump flash config is corrupted"), rows=(*TWO_SLOTS, ("core", "coredump", 0x30000, 0x4000))), "warn", "as it is"),
    ("core-dumps", device(app(b"Core dump flash config is corrupted"), rows=(*TWO_SLOTS, ("core", "coredump", 0x30000, 0x4000, True))), "pass", "encrypted"),
    ("debug-ports", app(), "unknown", ""),
    ("crash-debugger", app(), "pass", ""),
    ("crash-debugger", app(b"Entering gdb stub now."), "fail", "debugger"),
    ("stack-guard", app(), "warn", "off"),
    ("stack-guard", app(b"Stack smashing protect failure!"), "pass", ""),
    ("log", app(b"Wi-Fi password: %s"), "warn", "passwords"),
    ("log", app(b"The password must have 8 characters", b"password is wrong"), "pass", ""),
    ("log", app(b"user=%s&password=%s&", b"id=7&token=%s"), "pass", ""),
    ("build-paths", app(b"/home/emma/garden/main.c"), "warn", "emma"),
    ("build-paths", app(rb"C:\Users\emma\garden\main.c"), "warn", "emma"),
    ("build-paths", app(b"/home/runner/work/x.c", b"/IDF/components/x.c"), "pass", ""),
    ("test-app", device(app()), None, ""),
    ("test-app", device(app(), rows=(*TWO_SLOTS, ("bench", "test", 0x30000, 0x10000))), "warn", "bench"),
]  # fmt: skip


@pytest.mark.parametrize("id, data, status, word", CASES, ids=[f"{c[0]}-{c[2]}-{n}" for n, c in enumerate(CASES)])
def test_check(id, data, status, word):
    r = ask(id, data)
    assert (r and r.status) == status, r
    if r:
        assert word in r.found, r.found


def test_settings_of_the_build():
    def says(id, **config):
        return ask(id, device(app()), **config).status

    assert says("signature", SECURE_BOOT=True) == "fail"
    assert says("rollback", BOOTLOADER_APP_ROLLBACK_ENABLE=True) == "pass" and says("rollback", BOOTLOADER_APP_ROLLBACK_ENABLE=False) == "warn"
    assert says("flash-encryption", SECURE_FLASH_ENC_ENABLED=True) == "pass"
    assert says("flash-encryption", SECURE_FLASH_ENC_ENABLED=True, SECURE_FLASH_ENCRYPTION_MODE_DEVELOPMENT=True) == "fail"
    assert says("server-check", ESP_TLS_SKIP_SERVER_CERT_VERIFY=True) == "fail"
    assert says("log", LOG_DEFAULT_LEVEL=4) == "warn" and says("log", LOG_DEFAULT_LEVEL=2) == "pass"


def test_fuses():
    data = device(app(), boot(SECURE, ENCRYPT))
    closed = {"ABS_DONE_1": {"v": 1}, "ABS_DONE_0": False}
    assert closed and ask("secure-boot", data, {"ABS_DONE_1": True}).status == "pass"
    assert ask("secure-boot", data, {"ABS_DONE_1": False}).status == "fail" and ask("secure-boot", data, {"ABS_DONE_0": True}).status == "warn"
    assert ask("flash-encryption", data, {"FLASH_CRYPT_CNT": 127, "DISABLE_DL_ENCRYPT": True}).status == "pass"
    assert ask("flash-encryption", data, {"FLASH_CRYPT_CNT": 1}).status == "fail" and ask("flash-encryption", data, {"FLASH_CRYPT_CNT": 0}).status == "fail"
    assert ask("debug-ports", data, {"JTAG_DISABLE": False}).status == "fail"
    assert ask("debug-ports", data, {"JTAG_DISABLE": True, "UART_DOWNLOAD_DIS": True}).status == "pass"


@pytest.mark.parametrize("secret", ["sunflower-seeds", "Sonnenblumenkerne", "ключ-от-теплицы"])
def test_own_secrets_in_every_disguise(secret):
    import base64

    raw = secret.encode()
    ways = [raw, secret.encode("utf-16-le"), raw.hex().encode(), raw.hex().upper().encode(), raw[::-1]]
    ways += [base64.b64encode(b"user:"[:n] + raw) for n in range(6)]
    for hidden in ways:
        r = ask("known-secrets", app(b"before", hidden, b"after"), known={"wifi": secret})
        assert r.status == "fail" and r.places[0].text.startswith("wifi ") and secret not in r.places[0].text
    assert ask("known-secrets", app(b"nothing"), known={"wifi": secret}).status == "pass"
    assert ask("known-secrets", app(b"nothing")).status == "unknown"


# Put together here, so that nobody's scanner mistakes this file for a leak.
TOKENS = {
    "AWS access key": "AKIA" + "IOSFODNN7EXAMPLE",
    "Azure IoT connection string": "HostName=a.azure-devices.net;DeviceId=d;SharedAccessKey=" + "k" * 43 + "=",
    "Google API key": "AIza" + "b" * 35,
    "GitHub token": "ghp_" + "c" * 36,
    "GitLab token": "glpat-" + "d" * 20,
    "Slack token": "xoxb-" + "1" * 24,
    "Telegram bot token": "123456789" + ":AA" + "e" * 33,
    "Discord webhook": "https://discord.com/api/webhooks/" + "2" * 18 + "/" + "f" * 68,
    "Stripe key": "sk_live_" + "g" * 24,
    "SendGrid key": "SG." + "h" * 22 + "." + "i" * 43,
    "OpenAI or Anthropic key": "sk-proj-" + "j" * 40,
    "JSON web token": "eyJ" + "k" * 20 + ".eyJ" + "l" * 20 + "." + "m" * 30,
    "Authorization header": "Authorization: Basic " + "n" * 20,
}


def test_every_kind_of_token():
    assert set(TOKENS) == {name for name, _ in KEYS}
    for name, value in TOKENS.items():
        r = ask("tokens", app(b"x", value.encode(), b"y"))
        assert r.status == "fail" and r.places[0].text.startswith(name) and value not in r.places[0].text


def test_every_check_is_asked_about():
    assert {c.id for c in CHECKS} - {c[0] for c in CASES} == {"known-secrets", "stored-secrets", "open-wifi"}  # the last two: test_samples.py
