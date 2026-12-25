"""esp32-audit FIRMWARE"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from . import __version__, report
from .checks import FAIL, WARN, audit
from .flash import load
from .fuses import Fuses
from .image import BadImage


def main(argv: list[str] | None = None) -> int:
    p = argparse.ArgumentParser(
        prog="esp32-audit",
        description="Looks into an ESP32 firmware and says what an EN 18031 or CRA assessment would stumble over.",
        epilog="Exit code 0: nothing at or above --fail-on, 1: something, 2: the file can't be read.",
    )
    p.add_argument("firmware", type=Path, help="app image, image of the whole flash (.bin or .bin.gz), or a build folder")
    p.add_argument("--fuses", type=Path, metavar="JSON", help="output of: espefuse.py summary --format json")
    p.add_argument("--look-for", type=Path, metavar="FILE", help="your own secrets, one NAME=value per line; only the names are printed")
    p.add_argument("--html", type=Path, metavar="FILE", help="write the report as a page to print")
    p.add_argument("--json", type=Path, metavar="FILE", help="write the findings as JSON")
    p.add_argument("--sarif", type=Path, metavar="FILE", help="write the findings for code scanning")
    p.add_argument("--sbom", type=Path, metavar="FILE", help="write the list of parts as CycloneDX 1.6")
    p.add_argument("--fail-on", choices=("problem", "explain", "never"), default="problem", help="when to end with exit code 1 (default: problem)")
    p.add_argument("-a", "--all", action="store_true", help="every place, and the details of what is fine")
    p.add_argument("--version", action="version", version=__version__)
    a = p.parse_args(argv)
    try:
        fw = load(a.firmware)
        fuses = Fuses.read(a.fuses.read_text(encoding="utf-8")) if a.fuses else None
        known = secrets(a.look_for.read_text(encoding="utf-8")) if a.look_for else None
    except (OSError, BadImage, ValueError) as e:
        print(f"esp32-audit: {e}", file=sys.stderr)
        return 2
    results = audit(fw, fuses, known)
    for path, make in ((a.html, report.page), (a.json, report.as_json), (a.sarif, report.sarif), (a.sbom, report.sbom)):
        if path:
            path.write_text(make(fw, results), encoding="utf-8", newline="\n")
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    print(report.text(fw, results, a.all, sys.stdout.isatty()), end="")
    levels = {"problem": (FAIL,), "explain": (FAIL, WARN), "never": ()}[a.fail_on]
    return int(any(r.status in levels for r in results))


def secrets(content: str) -> dict[str, str]:
    out = {}
    for line in content.splitlines():
        if line.strip() and not line.lstrip().startswith("#"):
            name, eq, value = line.partition("=")
            if not eq or not value.strip():
                raise ValueError("every line of the --look-for file has to be NAME=value")
            out[name.strip()] = value.strip().strip("\"'")
    return out
