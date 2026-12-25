"""Builds the page that audits a firmware in the browser: python page/build.py site

Python for the browser (Pyodide) comes from npm once and is checked against its hash. The page then loads
nothing from other sites.
"""

import base64
import hashlib
import io
import os
import shutil
import sys
import tarfile
import urllib.request
import zipfile
from pathlib import Path

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent
sys.path.insert(0, str(ROOT))

from esp32_audit import report  # noqa: E402
from esp32_audit.checks import audit  # noqa: E402
from esp32_audit.flash import load  # noqa: E402

PYODIDE = "https://registry.npmjs.org/pyodide/-/pyodide-314.0.8.tgz"
SHA512 = "74Wq1kXOC+CCEzAfxuRAO701nAcCMLjf8NrwvWpu8S41dVMXwXmLQ05dYB+F4e46AdnGo0oq7YHSVUpHsoarLQ=="
NEEDED = ("pyodide.mjs", "pyodide.asm.mjs", "pyodide.asm.wasm", "python_stdlib.zip", "pyodide-lock.json")
REPORTS = {"html": report.page, "json": report.as_json, "sarif": report.sarif, "cdx.json": report.sbom}


def pyodide(site: Path) -> None:
    if ready := os.environ.get("PYODIDE_TGZ"):
        data = Path(ready).read_bytes()
    else:
        with urllib.request.urlopen(PYODIDE, timeout=120) as r:
            data = r.read()
    if base64.b64encode(hashlib.sha512(data).digest()).decode() != SHA512:
        sys.exit("the Pyodide package is not the one this page was made with")
    (site / "pyodide").mkdir()
    with tarfile.open(fileobj=io.BytesIO(data)) as tar:
        for name in NEEDED:
            (site / "pyodide" / name).write_bytes(tar.extractfile(f"package/{name}").read())


def main(site: Path) -> None:
    if site.exists():
        shutil.rmtree(site)
    site.mkdir(parents=True)
    pyodide(site)
    with zipfile.ZipFile(site / "esp32_audit.zip", "w", zipfile.ZIP_DEFLATED) as z:
        for f in sorted((ROOT / "esp32_audit").iterdir()):
            if f.suffix in (".py", ".json"):
                z.write(f, f"esp32_audit/{f.name}")
    for name in ("before", "after"):
        fw = load(ROOT / "samples" / f"{name}.bin.gz")
        results = audit(fw)
        for kind, make in REPORTS.items():
            (site / f"{name}.{kind}").write_text(make(fw, results), encoding="utf-8", newline="\n")
    for f in ("index.html", "page.js"):
        shutil.copy(HERE / f, site)
    print(site, f"{sum(f.stat().st_size for f in site.rglob('*') if f.is_file()) / 1e6:.1f} MB")


if __name__ == "__main__":
    main(Path(sys.argv[1] if len(sys.argv) > 1 else "site"))
