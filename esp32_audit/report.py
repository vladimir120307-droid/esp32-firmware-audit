"""The findings as text, JSON, SARIF, a CycloneDX parts list and a page to print."""

from __future__ import annotations

import datetime as dt
import json
import uuid
from html import escape

from . import __version__, idf
from .checks import CHECKS, FAIL, PASS, UNKNOWN, WARN, Result, Subject, advisories
from .flash import Firmware, Place
from .idf import Version

HOME = "https://github.com/vladimir120307-droid/esp32-firmware-audit"
ORDER = (FAIL, WARN, UNKNOWN, PASS)
LABEL = {FAIL: "Problem", WARN: "Explain", UNKNOWN: "Can't tell", PASS: "Fine"}
HEADING = {FAIL: "Problems", WARN: "To explain", UNKNOWN: "What the file can't tell", PASS: "Fine"}
MEANING = {
    FAIL: "Fix it before an assessor sees the device.",
    WARN: "Fix it, or write down why it is acceptable in your product.",
    UNKNOWN: "The file doesn't show it. Each line says where to look.",
    PASS: "The file shows that this is done.",
}
MECHANISMS = {
    "ACM": "access control",
    "AUM": "authentication",
    "SUM": "secure update",
    "SSM": "secure storage",
    "SCM": "secure communication",
    "CCK": "confidential cryptographic keys",
    "GEC": "general equipment capabilities",
    "CRY": "cryptography",
}
BEYOND = [
    ("Access control and logins", "ACM, AUM", "who can change what over Wi-Fi, Bluetooth, the app and the buttons, and whether default passwords exist"),
    ("Holding out against floods", "RLM", "whether the device comes back after a denial of service attack"),
    ("Network equipment", "NMM, TCM", "monitoring and traffic control, if your device passes on traffic of others"),
    ("Deleting user data", "CRA I (2)(m)", "whether a factory reset really removes everything"),
    ("How you handle reports", "CRA II", "a contact for security reports, a promise how long you give updates, and who writes them"),
]


def text(fw: Firmware, results: list[Result], everything: bool = False, colour: bool = False) -> str:
    paint = {FAIL: "31;1", WARN: "33;1", UNKNOWN: "36", PASS: "32"}
    mark = (lambda s, t: f"\033[{paint[s]}m{t}\033[0m") if colour else (lambda s, t: t)
    out = [headline(fw), f"SHA-256 {fw.sha256}", "", summary(results), ""]
    for r in ordered(results):
        ref = "  ".join(x for x in (r.en, r.cra and f"CRA {r.cra}") if x)
        if r.status == PASS and not everything:
            out.append(f"{mark(PASS, 'Fine'):<{19 if colour else 11}}{r.title}")
            continue
        out.append(f"{mark(r.status, LABEL[r.status]):<{(22 if r.status in (FAIL, WARN) else 20) if colour else 11}}{r.title}  [{ref}]")
        out.append(f"{'':11}{r.found}")
        shown = r.places if everything else r.places[:5]
        out += [f"{'':13}{where(p)}{p.text}" for p in shown]
        if len(r.places) > len(shown):
            out.append(f"{'':13}and {len(r.places) - len(shown)} more")
        if r.advice:
            out.append(f"{'':11}{r.advice}")
        out.append("")
    return "\n".join(out).rstrip() + "\n"


def headline(fw: Firmware) -> str:
    app = product(fw)
    versions = [i.idf for _, i in fw.images() if i.idf]
    return ", ".join(x for x in (fw.name, fw.chip, f"ESP-IDF {versions[0]}" if versions else "", app.get("name"), app.get("version")) if x)


def product(fw: Firmware) -> dict[str, str]:
    """The app descriptor, if it is about the product. In an Arduino build it is about the core."""
    app = fw.app.app if fw.app else {}
    return {} if app.get("name") == "arduino-lib-builder" else app


def summary(results: list[Result]) -> str:
    n = {s: sum(r.status == s for r in results) for s in ORDER}
    return f"{n[FAIL]} {'problem' if n[FAIL] == 1 else 'problems'}, {n[WARN]} to explain, {n[UNKNOWN]} the file can't tell, {n[PASS]} fine"


def ordered(results: list[Result]) -> list[Result]:
    return sorted(results, key=lambda r: ORDER.index(r.status))


def where(p: Place) -> str:
    return "" if p.offset is None else f"0x{p.offset:06x} {p.piece}: "


def as_json(fw: Firmware, results: list[Result]) -> str:
    return _dump(
        {
            "tool": f"esp32-firmware-audit {__version__}",
            "known_holes_as_of": idf.DATA["asof"],
            "file": fw.name,
            "sha256": fw.sha256,
            "chip": fw.chip,
            "app": fw.app.app if fw.app else {},
            "counts": {s: sum(r.status == s for r in results) for s in ORDER},
            "results": [
                {
                    "id": r.id,
                    "status": r.status,
                    "title": r.title,
                    "found": r.found,
                    "advice": r.advice,
                    "en_18031_1": r.en,
                    "cra_annex_i": r.cra,
                    "places": [
                        {k: v for k, v in {"offset": p.offset, "in": p.piece, "text": p.text, "link": p.link}.items() if v not in ("", None)} for p in r.places
                    ],
                }
                for r in ordered(results)
            ],
        }
    )


def sarif(fw: Firmware, results: list[Result]) -> str:
    """Problems and points to explain, for GitHub's code scanning and other viewers."""

    def location(p: Place | None) -> dict:
        region = {"startLine": 1}
        if p and p.offset is not None:
            region |= {"byteOffset": p.offset, "byteLength": 1}
        return {"physicalLocation": {"artifactLocation": {"uri": fw.name}, "region": region}}

    rules = [
        {
            "id": c.id,
            "shortDescription": {"text": c.title},
            "helpUri": f"{HOME}#what-it-checks",
            "properties": {"tags": ["security", *(f"EN 18031-1 {x}" for x in [c.en] if x), f"CRA Annex I {c.cra}"]},
        }
        for c in CHECKS
    ]
    index = {c.id: n for n, c in enumerate(CHECKS)}
    found = [
        {
            "ruleId": r.id,
            "ruleIndex": index[r.id],
            "level": "error" if r.status == FAIL else "warning",
            "message": {"text": " ".join(x for x in (r.found, r.advice) if x) + "".join(f"\n{where(p)}{p.text}" for p in r.places)},
            "locations": [location(p) for p in [q for q in r.places if q.offset is not None][:10] or [None]],
            "partialFingerprints": {"check": r.id},
        }
        for r in ordered(results)
        if r.status in (FAIL, WARN)
    ]
    driver = {"name": "esp32-firmware-audit", "version": __version__, "informationUri": HOME, "rules": rules}
    return _dump(
        {
            "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
            "version": "2.1.0",
            "runs": [{"tool": {"driver": driver}, "results": found}],
        }
    )


def parts(fw: Firmware) -> list[dict]:
    """What the firmware is made of, as far as the image and the build folder show it."""
    said = next((i.idf for _, i in fw.images() if i.idf), "")
    out = []
    if said:
        v = Version(said)
        short = v.short if v.numbers else said
        out.append(
            {
                "type": "framework",
                "bom-ref": "esp-idf",
                "supplier": {"name": "Espressif Systems"},
                "name": "ESP-IDF",
                "version": short,
                "cpe": f"cpe:2.3:a:espressif:esp-idf:{short}:*:*:*:*:*:*:*",
                "purl": f"pkg:github/espressif/esp-idf@v{short}",
                "licenses": [{"license": {"id": "Apache-2.0"}}],
            }
        )
        code = b"".join(p.data for p in fw.pieces()[: len(fw.apps)])
        for name, (version, cpe) in v.parts().items():
            if any(sign in code for sign in idf.SIGNS.get(name, ())):
                out.append(
                    {
                        "type": "library",
                        "bom-ref": name.replace(" ", "-"),
                        "name": idf.NAMES.get(name, name),
                        "version": version,
                        "cpe": cpe,
                        "description": "Comes with ESP-IDF, its traces are in the image.",
                    }
                )
    for name, version in fw.libraries.items():
        out.append({"type": "library", "bom-ref": f"project/{name}", "name": name, "version": version})
    return out


def sbom(fw: Firmware, results: list[Result] | None = None) -> str:
    """CycloneDX 1.6."""
    app = product(fw)
    have = parts(fw)
    holes = [
        {
            "id": a["id"],
            "source": {"name": "Espressif", "url": a["url"]},
            "ratings": [{"severity": a["severity"]}],
            "description": a["title"],
            "analysis": {"state": "in_triage", "detail": "The part is in the image." if a["here"] else "No trace of the part in the image."},
            "affects": [{"ref": "esp-idf"}],
        }
        for a in advisories(Subject(fw, None, {}, dt.date.today()))
    ]
    main = {
        "type": "firmware",
        "bom-ref": "firmware",
        "name": app.get("name") or fw.name,
        "version": app.get("version") or "unknown",
        "hashes": [{"alg": "SHA-256", "content": fw.sha256}],
    }
    return _dump(
        {
            "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
            "bomFormat": "CycloneDX",
            "specVersion": "1.6",
            "serialNumber": f"urn:uuid:{uuid.uuid5(uuid.NAMESPACE_URL, HOME + fw.sha256)}",
            "version": 1,
            "metadata": {
                "timestamp": dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
                "tools": {"components": [{"type": "application", "name": "esp32-firmware-audit", "version": __version__}]},
                "component": main,
            },
            "components": have,
            "dependencies": [{"ref": "firmware", "dependsOn": [p["bom-ref"] for p in have]}],
            "vulnerabilities": holes,
        }
    )


def _dump(data: dict) -> str:
    return json.dumps(data, indent=2, ensure_ascii=False) + "\n"


# The page


def page(fw: Firmware, results: list[Result], today: dt.date | None = None) -> str:
    day = today or dt.date.today()
    app = product(fw)
    title = " ".join(x for x in (app.get("name"), app.get("version")) if x) or fw.name
    count = {s: sum(r.status == s for r in results) for s in ORDER}
    facts = [
        ("File", fw.name if fw.name != title else ""),
        ("SHA-256", fw.sha256),
        ("Chip", fw.chip),
        ("ESP-IDF", ", ".join(dict.fromkeys(i.idf for _, i in fw.images() if i.idf)) or "not known"),
        ("Built", app.get("built", "")),
        ("Checked", f"{day:%d %b %Y}, holes known on {dt.date.fromisoformat(idf.DATA['asof']):%d %b %Y}"),
    ]
    body = [
        f"<header><p class=kind>Firmware evidence</p><h1>{escape(title)}</h1>",
        "<dl>" + "".join(f"<dt>{k}</dt><dd>{escape(str(v))}</dd>" for k, v in facts if v) + "</dl></header>",
        "<ul class=sum>"
        + "".join(f"<li class={s}><b>{count[s]}</b> {LABEL[s].lower() if count[s] == 1 or s != FAIL else 'problems'}</li>" for s in ORDER)
        + "</ul>",
        _map(fw),
    ]
    for s in ORDER:
        rows = [r for r in results if r.status == s]
        if rows:
            body.append(f"<section class={s}><h2>{HEADING[s]}</h2><p class=lead>{MEANING[s]}</p>{''.join(map(_finding, rows))}</section>")
    if have := parts(fw):
        rows = "".join(f"<tr><td>{escape(p['name'])}</td><td>{escape(p['version'])}</td></tr>" for p in have)
        body.append(f"<section><h2>What it is made of</h2><table><tr><th>Part</th><th>Version</th></tr>{rows}</table></section>")
    rows = "".join(f"<tr><td>{a}</td><td>{b}</td><td>{escape(c)}</td></tr>" for a, b, c in BEYOND)
    body.append(
        "<section><h2>What no image can tell</h2><p class=lead>An assessment also needs the device and your documents.</p>"
        f"<table><tr><th>Topic</th><th>Belongs to</th><th>Question</th></tr>{rows}</table>"
        "<p class=small>The letters are the mechanisms of EN 18031-1: "
        + ", ".join(f"{k} {v}" for k, v in MECHANISMS.items())
        + ". CRA is Annex I of Regulation (EU) 2024/2847. This report is evidence for an assessment. It isn't one, and it isn't a certificate.</p>"
        f'<p class=small>Made with <a href="{HOME}">esp32-firmware-audit {__version__}</a></p></section>'
    )
    return (
        '<!doctype html><html lang=en><meta charset=utf-8><meta name=viewport content="width=device-width,initial-scale=1">'
        f"<title>{escape(title)}: firmware evidence</title><style>{CSS}</style><main>{''.join(body)}</main></html>\n"
    )


def _finding(r: Result) -> str:
    ref = " ".join(f"<span>{escape(x)}</span>" for x in (r.en, r.cra and f"CRA {r.cra}") if x)
    places = "".join(
        "<li>"
        + (f"<code>0x{p.offset:06x}</code> <em>{escape(p.piece)}</em> " if p.offset is not None else "")
        + (f'<a href="{escape(p.link)}">{escape(p.text)}</a>' if p.link else escape(p.text))
        + "</li>"
        for p in r.places
    )
    if len(r.places) > 6:
        places = f"<details><summary>{len(r.places)} places</summary><ul>{places}</ul></details>"
    elif places:
        places = f"<ul>{places}</ul>"
    advice = f"<p class=do>{escape(r.advice)}</p>" if r.advice else ""
    return f"<article id={r.id}><h3>{escape(r.title)}</h3><p class=ref>{ref}</p><p>{escape(r.found)}</p>{places}{advice}</article>"


STATE = {"image": "code", "plain": "readable data", "scrambled": "encrypted", "empty": "empty", "not known": "not in the file"}


def _map(fw: Firmware) -> str:
    regions = fw.map()
    if not regions:
        return ""
    bar = "".join(f'<i class="{r.state.replace(" ", "-")}" style="flex-grow:{r.size}" title="{escape(r.name)}"></i>' for r in regions)
    marked = any(r.encrypted for r in regions)
    rows = "".join(
        f"<tr><td><code>0x{r.offset:06x}</code></td><td>{escape(r.name)}</td><td class=n>{_size(r.size)}</td>"
        f'<td><i class="{r.state.replace(" ", "-")}"></i>{STATE[r.state]}</td>'
        + (f"<td>{'must be encrypted' if r.encrypted else ''}</td>" if marked else "")
        + "</tr>"
        for r in regions
    )
    head = "<th>From</th><th>Name</th><th class=n>Size</th><th>In it</th>" + ("<th>Table says</th>" if marked else "")
    return f"<section class=map><h2>The flash</h2><div class=bar>{bar}</div><table><tr>{head}</tr>{rows}</table></section>"


def _size(n: int) -> str:
    return f"{n / 1048576:.2f} MB" if n >= 1048576 else f"{n // 1024} KB"


CSS = """
:root{--ink:#1b1f24;--soft:#5b6470;--line:#d9dde2;--fail:#b42318;--warn:#8a5a00;--unknown:#4a5a78;--pass:#1b7340}
*{box-sizing:border-box}
body{margin:0;background:#eceef1;color:var(--ink);font:15px/1.5 system-ui,"Segoe UI",sans-serif}
main{max-width:920px;margin:32px auto;padding:52px 60px;background:#fff;box-shadow:0 1px 4px #0002}
h1{margin:0 0 22px;font-size:34px;line-height:1.15;letter-spacing:-.01em;overflow-wrap:anywhere}
h2{margin:0;font-size:21px}h3{margin:0;font-size:16px}p{margin:6px 0 0;max-width:70ch}
.kind{margin:0 0 4px;color:var(--soft);font-size:15px}
dl{display:grid;grid-template-columns:90px 1fr;gap:4px 16px;margin:0}dt{color:var(--soft)}dd{margin:0;overflow-wrap:anywhere}
.sum{display:flex;margin:30px 0 0;padding:0;list-style:none;border:1px solid var(--line);border-radius:6px}
.sum li{flex:1;padding:12px 16px;color:var(--soft)}.sum li+li{border-left:1px solid var(--line)}
.sum b{display:block;font-size:28px;line-height:1.15}
.fail h2,.sum .fail b{color:var(--fail)}.warn h2,.sum .warn b{color:var(--warn)}
.unknown h2,.sum .unknown b{color:var(--unknown)}.pass h2,.sum .pass b{color:var(--pass)}
section{margin-top:44px}.lead,.ref,.small{color:var(--soft)}.small{font-size:13px}
article{display:grid;grid-template-columns:1fr auto;gap:0 20px;padding:16px 0;border-top:1px solid var(--line);break-inside:avoid}
.lead+article{margin-top:14px}article>*{grid-column:1/-1}article h3{grid-column:1}article .ref{grid-column:2;grid-row:1;margin:0;font-size:13px;white-space:nowrap}
.ref span+span{margin-left:10px}
article ul{margin:8px 0 0;padding:0;list-style:none;font-size:14px}article li{padding:1px 0;overflow-wrap:anywhere}
article em{color:var(--soft);font-style:normal}summary{margin-top:8px;cursor:pointer}
code{font:13px ui-monospace,Consolas,monospace;color:var(--soft)}a{color:#0b57a4}
.do{padding-left:14px;border-left:3px solid var(--line)}
table{width:100%;margin-top:14px;border-collapse:collapse;font-size:14px}
th{color:var(--soft);font-weight:400;text-align:left}th,td{padding:5px 12px 5px 0;border-bottom:1px solid var(--line);vertical-align:top}.n{text-align:right;padding-right:28px}
.bar{display:flex;gap:2px;height:34px;margin-top:14px}.bar i{min-width:5px;flex-basis:0}
td i{display:inline-block;width:11px;height:11px;margin-right:8px;border-radius:2px;vertical-align:-1px}
.image{background:#33506f}.plain{background:#e08a1e}.scrambled{background:#3d9a63}.empty{background:#e3e6ea}
.not-known{background:repeating-linear-gradient(45deg,#c3c9d1 0 2px,#fff 2px 5px)}
@media(max-width:640px){main{margin:0;padding:24px 18px}.sum{flex-wrap:wrap}.sum li{flex:1 0 50%;border:0!important}article{display:block}article .ref{margin-top:2px}h1{font-size:27px}}
@media print{body{background:#fff}main{margin:0;padding:0;box-shadow:none;max-width:none}i{print-color-adjust:exact;-webkit-print-color-adjust:exact}}
"""
