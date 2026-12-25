"""Refreshes esp32_audit/idf.json: ESP-IDF releases, support dates, third-party parts, security advisories.

Everything comes from Espressif: the esp-idf repository on GitHub and the support chart on dl.espressif.com.
Needs a GitHub token in GITHUB_TOKEN, any will do.
"""

import datetime as dt
import functools
import json
import os
import re
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

OUT = Path(__file__).parents[1] / "esp32_audit" / "idf.json"
API = "https://api.github.com/repos/espressif/esp-idf/"
RAW = "https://raw.githubusercontent.com/"
CHART = "https://dl.espressif.com/dl/esp-idf/support-periods.svg"
OLDEST = (4, 0)
# Parts that never end up in an image, or whose version says nothing.
SKIP = re.compile(r"/lib$|_lib$|-lib$|lib_esp32|cmock|unity|SEGGER|/examples/|esptool|import_lib")


@functools.cache
def get(url: str, body: bytes | None = None) -> str | None:
    headers = {"User-Agent": "esp32-firmware-audit"}
    if url.startswith("https://api.github.com/"):
        headers["Authorization"] = "Bearer " + os.environ["GITHUB_TOKEN"]
    try:
        with urllib.request.urlopen(urllib.request.Request(url, body, headers), timeout=60) as r:
            return r.read().decode()
    except urllib.error.HTTPError as e:
        if e.code == 404:
            return None
        raise


def pages(path: str):
    n = 1
    while batch := json.loads(get(f"{API}{path}?per_page=100&page={n}")):
        yield from batch
        n += 1


def releases() -> dict[str, str]:
    """Version to date, stable releases only."""
    out = {}
    for r in pages("releases"):
        m = re.fullmatch(r"v(\d+)\.(\d+)(?:\.(\d+))?", r["tag_name"])
        if m and not r["prerelease"] and (int(m[1]), int(m[2])) >= OLDEST:
            out[r["tag_name"][1:]] = r["published_at"][:10]
    return out


def number(version: str) -> tuple[int, ...]:
    v = tuple(int(n) for n in version.split("."))
    return v + (0,) * (3 - len(v))


def months_later(day: str, months: int) -> str:
    d = dt.date.fromisoformat(day)
    m = d.month - 1 + months
    return dt.date(d.year + m // 12, m % 12 + 1, min(d.day, 28)).isoformat()


def branches(rel: dict[str, str]) -> dict[str, dict]:
    """End of support from Espressif's chart. Branches it no longer shows: 30 months after the first release."""
    chart = [c.strip() for c in re.findall(r"<!--(.*?)-->", get(CHART), re.S)]
    names = [c[1:] for c in chart if re.fullmatch(r"v\d+\.\d+", c)]
    days = [c for c in chart if re.fullmatch(r"\d\d \w{3} \d{4}", c)]
    ends = {n: dt.datetime.strptime(days[3 * i + 2], "%d %b %Y").date().isoformat() for i, n in enumerate(names)}
    out = {}
    for v in sorted(rel, key=number):
        b = ".".join(v.split(".")[:2])
        out.setdefault(b, {"first": rel[v]})["latest"] = v
    for b, d in out.items():
        d["end"] = ends.get(b) or months_later(d["first"], 30)
    return out


def manifest(text: str) -> dict:
    return {k: v.strip().strip("'\"") for k, v in re.findall(r"^(name|version|cpe|supplier):[ \t]*(.+)$", text, re.M)}


def files(tag: str, paths: list[str], folders: list[str]) -> tuple[dict[str, str], dict[str, str]]:
    """Texts of files and commits of submodules at one tag, all in one request."""
    ask = [f'f{i}: object(expression: "{tag}:{p}") {{ ... on Blob {{ text }} }}' for i, p in enumerate(paths)]
    ask += [f'd{i}: object(expression: "{tag}:{p}") {{ ... on Tree {{ entries {{ name type oid }} }} }}' for i, p in enumerate(folders)]
    query = '{ repository(owner: "espressif", name: "esp-idf") { ' + " ".join(ask) + " } }"
    answer = json.loads(get("https://api.github.com/graphql", json.dumps({"query": query}).encode()))
    found = answer["data"]["repository"]
    texts = {p: found[f"f{i}"]["text"] for i, p in enumerate(paths) if found[f"f{i}"]}
    commits = {f"{p}/{e['name']}": e["oid"] for i, p in enumerate(folders) for e in (found[f"d{i}"] or {}).get("entries", []) if e["type"] == "commit"}
    return texts, commits


def places(version: str) -> tuple[set[str], set[str]]:
    """Where one release keeps manifests and submodules."""
    tree = json.loads(get(f"{API}git/trees/v{version}?recursive=1"))["tree"]
    use = [e for e in tree if e["path"].startswith("components/") and not SKIP.search(e["path"])]
    manifests = {e["path"] for e in use if e["path"].endswith("/sbom.yml")}
    return manifests, {e["path"].rsplit("/", 1)[0] for e in use if e["type"] == "commit"}


def parts(version: str, manifests: list[str], folders: list[str]) -> dict[str, dict]:
    """The third-party parts Espressif lists in the SBOM manifests of one release."""
    texts, commits = files("v" + version, [".gitmodules", *manifests], folders)
    modules = {}
    for block in re.split(r"\[submodule ", texts.pop(".gitmodules"))[1:]:
        fields = dict(re.findall(r"^\s*([\w-]+)\s*=\s*(.+?)\s*$", block, re.M))
        modules[fields["path"]] = fields
    found = {path[: -len("/sbom.yml")]: manifest(t) for path, t in texts.items()}
    for path, commit in commits.items():
        m = modules.get(path, {})
        if SKIP.search(path) or not m:
            continue
        if "sbom-version" in m:
            found[path] = {"version": m["sbom-version"], "cpe": m.get("sbom-cpe", "")}
        else:
            repo = "/".join(re.sub(r"\.git$", "", m["url"]).split("/")[-2:])
            found[path] = manifest(get(f"{RAW}{repo}/{commit}/sbom.yml") or "")
    return {
        (f.get("name") or path.split("/")[-1]).lower(): {"version": f["version"].removeprefix("v"), "cpe": f.get("cpe", "")}
        for path, f in found.items()
        if f.get("version")
    }


def advisories() -> list[dict]:
    out = []
    batch = json.loads(get(f"{API}security-advisories?per_page=100"))  # this list has no page numbers
    assert len(batch) < 100, "time to follow the links to the next page"
    for a in batch:
        fixed = {}
        for v in a["vulnerabilities"]:
            m = re.search(r"(\d+)\.(\d+)(?:\.(\d+))?", v["patched_versions"] or "")
            if m:
                fixed[f"{m[1]}.{m[2]}"] = f"{m[1]}.{m[2]}.{m[3] or 0}"
        package = (a["vulnerabilities"][0]["package"] or {}).get("name", "") if a["vulnerabilities"] else ""
        out.append(
            {
                "id": a["cve_id"] or a["ghsa_id"],
                "severity": a["severity"],
                "published": a["published_at"][:10],
                "title": a["summary"].strip(),
                "part": re.sub(r"\s*\(ESP-IDF\)", "", package).strip(),
                "url": a["html_url"],
                "fixed": fixed,
            }
        )
    return sorted(out, key=lambda a: (a["published"], a["id"]), reverse=True)


def main() -> None:
    rel = releases()
    known = branches(rel)
    with ThreadPoolExecutor(8) as pool:
        where = list(pool.map(places, [b["latest"] for b in known.values()]))
        manifests, folders = (sorted(set().union(*w)) for w in zip(*where))
        found = dict(zip(rel, pool.map(lambda v: parts(v, manifests, folders), rel)))
    table: dict[str, dict] = {}
    for version, names in sorted(found.items(), key=lambda kv: number(kv[0])):
        for name, p in names.items():
            entry = table.setdefault(name, {"cpe": "", "versions": {}})
            entry["cpe"] = p["cpe"] or entry["cpe"]
            entry["versions"][version] = p["version"]
    data = {
        "asof": dt.date.today().isoformat(),
        "branches": known,
        "advisories": advisories(),
        "parts": dict(sorted(table.items())),
    }
    OUT.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8", newline="\n")
    print(f"{len(rel)} releases, {len(data['advisories'])} advisories, {len(table)} parts, {OUT.stat().st_size} bytes")


if __name__ == "__main__":
    main()
