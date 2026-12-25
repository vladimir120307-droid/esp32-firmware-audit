import re
from pathlib import Path

from esp32_audit import cli
from esp32_audit.checks import CHECKS
from esp32_audit.secrets import KEYS

README = (Path(__file__).resolve().parent.parent / "README.md").read_text(encoding="utf-8")


def test_numbers():
    assert f"There are {len(CHECKS)} checks." in README and f"access keys of {len(KEYS)} kinds" in README


def test_options(capsys):
    try:
        cli.main(["--help"])
    except SystemExit:
        pass
    known = set(re.findall(r"--[a-z-]+", capsys.readouterr().out))
    lines = "\n".join(line for line in README.splitlines() if "esp32-audit " in line or line.startswith("| `--"))
    assert set(re.findall(r"--[a-z-]+", lines)) - {"--format"} <= known
