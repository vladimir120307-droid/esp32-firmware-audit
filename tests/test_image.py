import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import ec, rsa
from make import app, boot, image

from esp32_audit.image import BadImage, parse


def test_app():
    i = parse(app(b"hello", chip=9, secure=3))
    assert (i.chip, i.idf, i.problems) == ("ESP32-S3", "v5.5.6", [])
    assert i.app["name"] == "thing" and i.app["version"] == "2.4.0" and i.app["built"] == "Dec 24 2026 10:20:30" and i.app["secure_version"] == "3"


def test_boot():
    i = parse(b"\xff" * 64 + boot(idf="v5.4.1"), 64)
    assert i.boot and not i.app and i.idf == "v5.4.1" and i.offset == 64


def test_damage():
    good = app(b"hello world")
    assert parse(good[:-40]).problems == ["the file ends in the middle of the image"] or "checksum" in parse(good[:-40]).problems[0]
    for at in (60, len(good) - 34, len(good) - 1):
        bad = bytearray(good)
        bad[at] ^= 1
        assert parse(bytes(bad)).problems
    with pytest.raises(BadImage):
        parse(b"\xe9" + b"\xff" * 100)
    with pytest.raises(BadImage):
        parse(b"")


KEYS = {
    "RSA-3072": lambda: rsa.generate_private_key(65537, 3072),
    "ECDSA P-192": lambda: ec.generate_private_key(ec.SECP192R1()),
    "ECDSA P-256": lambda: ec.generate_private_key(ec.SECP256R1()),
    "ECDSA P-384": lambda: ec.generate_private_key(ec.SECP384R1()),
}


@pytest.mark.parametrize("kind", KEYS)
def test_signature_by_espsecure(kind, espressif, tmp_path):
    pem = KEYS[kind]().private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption())
    (tmp_path / "key.pem").write_bytes(pem)
    (tmp_path / "app.bin").write_bytes(app(b"signed", b"x" * 9000))
    espressif("espsecure", "sign_data", "-v", "2", "-k", tmp_path / "key.pem", "-o", tmp_path / "out.bin", tmp_path / "app.bin")
    espressif("espsecure", "digest_sbv2_public_key", "-k", tmp_path / "key.pem", "-o", tmp_path / "digest.bin")
    signed = (tmp_path / "out.bin").read_bytes()
    (s,) = parse(signed).signatures
    assert (s.kind, s.valid, s.key) == (kind, True, (tmp_path / "digest.bin").read_bytes().hex())

    changed = bytearray(signed)
    changed[4000] ^= 1  # inside the text
    (s,) = parse(bytes(changed)).signatures
    assert not s.valid and s.why
    changed = bytearray(signed)
    changed[-4096 + 900] ^= 1  # inside the signature block
    assert not any(s.valid for s in parse(bytes(changed)).signatures)


def test_unsigned():
    assert parse(image(b"abcd") + b"\xff" * 8192).signatures == []
