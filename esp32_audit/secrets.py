"""Things that must not be readable in an image. Nothing here is ever shown in full."""

from __future__ import annotations

import base64
import re

KEYS = [
    ("AWS access key", rb"(?<![A-Z0-9])(?:AKIA|ASIA)[A-Z2-7]{16}(?![A-Z0-9])"),
    ("Azure IoT connection string", rb"HostName=[\w.-]+;[\w=.;-]{0,200}?SharedAccessKey=[\w+/=]{20,}"),
    ("Google API key", rb"AIza[\w-]{35}(?![\w-])"),
    ("GitHub token", rb"gh[pousr]_[0-9A-Za-z]{36}|github_pat_\w{82}"),
    ("GitLab token", rb"glpat-[\w-]{20}"),
    ("Slack token", rb"xox[abprs]-[0-9A-Za-z-]{20,}"),
    ("Telegram bot token", rb"(?<!\d)\d{8,10}:AA[\w-]{33}(?![\w-])"),
    ("Discord webhook", rb"discord(?:app)?\.com/api/webhooks/\d{15,}/[\w-]{40,}"),
    ("Stripe key", rb"[sr]k_live_[0-9A-Za-z]{20,}"),
    ("SendGrid key", rb"SG\.[\w-]{22}\.[\w-]{43}"),
    ("OpenAI or Anthropic key", rb"sk-(?:proj|ant|svcacct)-[\w-]{32,}|(?<![\w-])sk-[0-9A-Za-z]{48}(?![\w-])"),
    ("JSON web token", rb"eyJ[\w-]{10,}\.eyJ[\w-]{10,}\.[\w-]{16,}"),
    ("Authorization header", rb"Authorization: (?:Basic|Bearer) [\w+/=.-]{12,}"),
]
LOGIN = re.compile(rb"[a-z][a-z0-9+.-]{2,9}://([^\s/:@%\0\"'<>{$]{1,64}):([^\s/@%\0\"'<>{$]{1,64})@[\w.-]+")
URL = re.compile(rb"\b(http|ws|mqtt|ftp|coap)://(?:[^\s/@\0\"'<>{$]{1,130}@)?([\w.-]+\.[a-zA-Z]{2,}|\d+\.\d+\.\d+\.\d+)(?::\d+)?(/[^\s\0\"'<>\\)]*)?")
# Namespaces, documentation and addresses in the own network are no traffic to worry about.
HARMLESS = re.compile(
    rb"w3\.org$|^schemas?\.|\.xmlsoap\.org$|json-schema\.org$|purl\.org$|^example\.|\.example\.|\.local$|\.lan$|"
    rb"^(?:127|10|192\.168|172\.(?:1[6-9]|2\d|3[01])|169\.254|4\.3\.2\.1|1\.1\.1\.1|8\.8\.8\.8)\b|^0\.0\.0\.0$|"
    rb"^(?:www\.)?(?:github\.com|arduino\.cc|espressif\.com|docs\.espressif\.com|gnu\.org|apache\.org|opensource\.org)$|"
    rb"^(?:connectivitycheck\.gstatic\.com|captive\.apple\.com|www\.msftconnecttest\.com|clients3\.google\.com)$"
)
UPDATE = re.compile(rb"\.bin\b|firmware|/ota|/update|upgrade", re.I)
SECRET_NAME = re.compile(r"pass|pwd|psk|secret|token|api_?key|priv|credential", re.I)


def masked(value: bytes | str) -> str:
    """Enough to find it, too little to use it."""
    if isinstance(value, bytes):
        value = value.decode("utf-8", "replace")
    shown = value[:4] if len(value) >= 16 else ""
    return f"{shown}… ({len(value)} characters)" if shown else f"{len(value)} characters"


def disguises(secret: str):
    """The ways a secret may lie in an image."""
    raw = secret.encode()
    yield "as it is", raw
    yield "in UTF-16", secret.encode("utf-16-le")
    yield "in hexadecimal", raw.hex().encode()
    yield "in hexadecimal", raw.hex().upper().encode()
    if len(raw) >= 8:
        yield "backwards", raw[::-1]
        for shift in range(3):  # base64 looks different depending on what stands before the secret
            coded = base64.b64encode(b"\0" * shift + raw)
            yield "in base64", coded[(0, 2, 3)[shift] : len(coded) - (4 if (shift + len(raw)) % 3 else 0)]
