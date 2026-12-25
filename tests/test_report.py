import json

import pytest
from make import app, device
from test_checks import KEY, TODAY

from esp32_audit import cli, report
from esp32_audit.checks import audit
from esp32_audit.flash import read

NASTY = '"><script>alert(1)</script>'


@pytest.fixture(scope="module")
def bad():
    texts = (KEY, b"http://a.shop/firmware.bin", b"mqtt://garden:tomatoes-2019@broker.shop", b"sta.pswd", b"\0tiT\0", b"TLS-ECDHE-RSA")
    fw = read(device(app(*texts, name=NASTY, version="2.4.0", idf="v5.3.1")), "thing.bin")
    fw.libraries = {"espressif/led_strip": "3.0.1"}
    return fw, audit(fw, today=TODAY)


def test_text(bad):
    out = report.text(*bad)
    assert "Problem    No private key in the image" in out and "tomatoes-2019" not in out and "0x" in out
    assert out.count("\n") < report.text(*bad, everything=True).count("\n")


def test_json(bad):
    data = json.loads(report.as_json(*bad))
    assert data["counts"]["fail"] == sum(r["status"] == "fail" for r in data["results"]) >= 3
    assert "tomatoes-2019" not in json.dumps(data)


def test_page_is_one_file_and_takes_no_orders_from_the_firmware(bad):
    html = report.page(*bad, today=TODAY)
    assert "<script" not in html and "&lt;script&gt;" in html and "src=" not in html and "tomatoes-2019" not in html
    assert all(f"<article id={r.id}>" in html for r in bad[1])


def test_sarif(bad):
    run = json.loads(report.sarif(*bad))["runs"][0]
    rules = run["tool"]["driver"]["rules"]
    assert run["results"] and all(rules[r["ruleIndex"]]["id"] == r["ruleId"] and r["level"] in ("error", "warning") for r in run["results"])
    key = next(r for r in run["results"] if r["ruleId"] == "private-keys")
    at = key["locations"][0]["physicalLocation"]["region"]["byteOffset"]
    assert bad[0].data[at:].startswith(b"-----BEGIN EC PRIVATE KEY")


def test_parts_list(bad):
    from cyclonedx.schema import SchemaVersion
    from cyclonedx.validation.json import JsonStrictValidator

    bom = report.sbom(*bad)
    assert JsonStrictValidator(SchemaVersion.V1_6).validate_str(bom) is None
    data = json.loads(bom)
    names = {c["name"]: c["version"] for c in data["components"]}
    assert names["ESP-IDF"] == "5.3.1" and {"lwIP", "Mbed TLS", "espressif/led_strip"} <= set(names) and "NimBLE" not in names
    assert data["vulnerabilities"]


def test_command(bad, tmp_path, capsys):
    (tmp_path / "thing.bin").write_bytes(bad[0].data)
    (tmp_path / "mine.txt").write_text("# mine\nbroker=tomatoes-2019\nother=not in there\n", encoding="utf-8")
    files = {k: tmp_path / f"out.{k}" for k in ("html", "json", "sarif", "sbom")}
    options = [x for k, f in files.items() for x in (f"--{k}", str(f))]
    assert cli.main([str(tmp_path / "thing.bin"), "--look-for", str(tmp_path / "mine.txt"), *options]) == 1
    out = capsys.readouterr().out
    assert "1 of 2 turned up" in out and "tomatoes-2019" not in out and all(f.stat().st_size > 500 for f in files.values())
    assert cli.main([str(tmp_path / "thing.bin"), "--fail-on", "never"]) == 0
    (tmp_path / "text.bin").write_text("no firmware")
    (tmp_path / "mine.txt").write_text("without a sign")
    assert cli.main([str(tmp_path / "text.bin")]) == 2 and cli.main([str(tmp_path / "missing.bin")]) == 2
    assert cli.main([str(tmp_path / "thing.bin"), "--look-for", str(tmp_path / "mine.txt")]) == 2
