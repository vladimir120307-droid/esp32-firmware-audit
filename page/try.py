"""Opens the built page in a browser and compares its answers with the command's: python page/try.py site"""

import json
import mimetypes
import subprocess
import sys
import tempfile
from pathlib import Path

from playwright.sync_api import sync_playwright

ROOT = Path(__file__).resolve().parent.parent
SAMPLES = ROOT / "samples"
HOME = "https://audit.test/"
for ending in (".js", ".mjs"):
    mimetypes.add_type("text/javascript", ending)
mimetypes.add_type("application/wasm", ".wasm")


def command(*options) -> dict:
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "out.json"
        subprocess.run([sys.executable, "-m", "esp32_audit", *map(str, options), "--json", str(out)], cwd=ROOT, stdout=subprocess.DEVNULL)
        return json.loads(out.read_text(encoding="utf-8"))


def main(site: str, channel: str | None = None, picture: str | None = None) -> None:
    elsewhere, errors = [], []

    def answer(route):  # straight from the disk, so that no virus scanner rewrites the page on the way
        url = route.request.url.partition("?")[0]
        file = Path(site) / (url.removeprefix(HOME) or "index.html")
        if not url.startswith(HOME) or not file.is_file():
            elsewhere.append(url)
            return route.abort()
        route.fulfill(path=file, content_type=mimetypes.guess_type(file.name)[0] or "application/octet-stream")

    with sync_playwright() as p:
        browser = p.chromium.launch(channel=channel)
        page = browser.new_page(viewport={"width": 1280, "height": 900})
        page.route("**/*", answer)
        page.on("console", lambda m: m.type == "error" and errors.append(m.text))
        page.on("pageerror", lambda e: errors.append(str(e)))
        page.goto(HOME)
        page.frame_locator("#report").get_by_text("No private key in the image").wait_for()
        if picture:
            page.screenshot(path=picture)

        fuses = Path(tempfile.gettempdir()) / "fuses.json"
        fuses.write_text(json.dumps({"ABS_DONE_1": {"value": False}, "FLASH_CRYPT_CNT": {"value": 0}, "JTAG_DISABLE": {"value": False}}))
        for name, more in (("after", []), ("before", []), ("after", [fuses])):
            page.set_input_files("#files", [SAMPLES / f"{name}.bin.gz", *more])
            page.get_by_text(f"This is {name}.bin.gz.").wait_for(timeout=120_000)
            with page.expect_download() as got:
                page.get_by_role("link", name="JSON").click()
            here = json.loads(Path(got.value.path()).read_text(encoding="utf-8"))
            there = command(SAMPLES / f"{name}.bin.gz", *(x for f in more for x in ("--fuses", f)))
            assert here == there, f"{name}: the page and the command disagree"
            print(name, *[f.name for f in more], here["counts"])
            page.evaluate("document.getElementById('say').textContent = ''")

        text = Path(tempfile.gettempdir()) / "notes.bin"
        text.write_text("no firmware at all")
        page.set_input_files("#files", text)
        page.get_by_text("neither an ESP32 image nor a dump").wait_for()
        assert not errors, errors
        assert not elsewhere, elsewhere
        browser.close()
    print("The page and the command agree, and the page asked nobody else.")


if __name__ == "__main__":
    main(*sys.argv[1:])
