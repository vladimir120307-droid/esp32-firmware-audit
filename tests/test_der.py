import datetime as dt

import pytest
from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives import serialization as s
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, rsa
from cryptography.x509.oid import NameOID

from esp32_audit import der

RSA, P256 = rsa.generate_private_key(65537, 2048), ec.generate_private_key(ec.SECP256R1())


def certificate(key=P256, ends=dt.datetime(2031, 5, 17), name="Greenhouse Root CA", signer=None):
    who = x509.Name([x509.NameAttribute(NameOID.ORGANIZATION_NAME, "Greenhouse"), x509.NameAttribute(NameOID.COMMON_NAME, name)])
    by = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Somebody else")]) if signer else who
    made = x509.CertificateBuilder().subject_name(who).issuer_name(by).public_key(key.public_key()).serial_number(7)
    return made.not_valid_before(dt.datetime(2020, 1, 1)).not_valid_after(ends).sign(signer or key, hashes.SHA256())


@pytest.mark.parametrize("ends", [dt.datetime(2031, 5, 17), dt.datetime(2049, 12, 31), dt.datetime(2050, 1, 1), dt.datetime(9999, 12, 31)])
@pytest.mark.parametrize("key", [RSA, P256])
def test_certificate(key, ends):
    body = certificate(key, ends).public_bytes(s.Encoding.DER)
    c = der.certificate(body)
    assert "Greenhouse Root CA" in c.subject and c.ends == ends.date() and c.own and c.key_bits == (2048 if key is RSA else 0)
    assert not der.certificate(certificate(key, ends, signer=P256).public_bytes(s.Encoding.DER)).own
    assert der.is_private_key(body) is None


FORMS = [s.PrivateFormat.TraditionalOpenSSL, s.PrivateFormat.PKCS8]


@pytest.mark.parametrize("key, form", [(RSA, FORMS[0]), (RSA, FORMS[1]), (P256, FORMS[0]), (P256, FORMS[1]), (ed25519.Ed25519PrivateKey.generate(), FORMS[1])])
def test_private_keys_in_every_wrapping(key, form):
    body = key.private_bytes(s.Encoding.DER, form, s.NoEncryption())
    text = key.private_bytes(s.Encoding.PEM, form, s.NoEncryption())
    assert der.is_private_key(body)
    around = b"\x30\x82" * 50 + b"abc"
    if not isinstance(key, ed25519.Ed25519PrivateKey):  # Mbed TLS can't read these, so nobody embeds them bare
        assert body in [b for _, _, b, _ in der.embedded(around + body + around)]
    ((at, label, inside),) = der.pem(around + text)
    assert inside == body and "PRIVATE KEY" in label and at == len(around)
    assert der.is_private_key(key.public_key().public_bytes(s.Encoding.DER, s.PublicFormat.SubjectPublicKeyInfo)) is None


def test_encrypted_private_key():
    text = P256.private_bytes(s.Encoding.PEM, FORMS[1], s.BestAvailableEncryption(b"secret"))
    assert [label for _, label, _ in der.pem(text)] == ["ENCRYPTED PRIVATE KEY"]
