#!/usr/bin/env python3
"""Refresh the NIST-derived reference CSVs from the official OSCAL content.

Pack v1.0. Read-only: downloads public NIST OSCAL JSON from the usnistgov/oscal-content
GitHub repository and writes three CSVs under data/frameworks/ plus a SHA-256 manifest.
No credentials, no tenant access, no writes anywhere except this project's data folder.

Outputs
  data/frameworks/nist-800-53r5-controls.csv   control id, family, title (catalog 5.x)
  data/frameworks/nist-800-53r5-baselines.csv  800-53B Low / Moderate / High membership
  data/frameworks/nist-sp800-171r3.csv         171 r3 requirements and their 800-53 source controls
  data/sources/oscal-manifest.json             URLs, sizes and SHA-256 of what was used

Usage
  python3 scripts/fetch_nist_oscal.py                 # download, then build
  python3 scripts/fetch_nist_oscal.py --from-dir DIR  # build from files already downloaded
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import sys
import urllib.request
from pathlib import Path

BASE = "https://raw.githubusercontent.com/usnistgov/oscal-content/main/nist.gov"
FILES = {
    "catalog": f"{BASE}/SP800-53/rev5/json/NIST_SP-800-53_rev5_catalog.json",
    "LOW": f"{BASE}/SP800-53/rev5/json/NIST_SP-800-53_rev5_LOW-baseline_profile.json",
    "MODERATE": f"{BASE}/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline_profile.json",
    "HIGH": f"{BASE}/SP800-53/rev5/json/NIST_SP-800-53_rev5_HIGH-baseline_profile.json",
    "171r3": f"{BASE}/SP800-171/rev3/json/NIST_SP800-171_rev3_catalog.json",
}
ROOT = Path(__file__).resolve().parent.parent


def clean(title: str) -> str:
    """House style: no em dashes. NIST titles use them as separators; use a colon instead."""
    return title.replace(" \u2014 ", ": ").replace("\u2014", ": ")


def oscal_to_id(oscal_id: str) -> str:
    """ac-2.1 -> AC-2(1); ac-2 -> AC-2."""
    m = re.fullmatch(r"([a-z]{2})-(\d+)(?:\.(\d+))?", oscal_id)
    if not m:
        raise ValueError(f"unexpected OSCAL control id: {oscal_id}")
    fam, num, enh = m.groups()
    return f"{fam.upper()}-{int(num)}" + (f"({int(enh)})" if enh else "")


def label_to_id(label: str) -> str:
    """AC-02(03) -> AC-2(3)."""
    m = re.fullmatch(r"([A-Z]{2})-0*(\d+)(?:\(0*(\d+)\))?", label.strip())
    if not m:
        raise ValueError(f"unexpected 800-53 label: {label}")
    fam, num, enh = m.groups()
    return f"{fam}-{num}" + (f"({enh})" if enh else "")


def load(src: dict[str, Path]) -> dict[str, dict]:
    return {k: json.loads(p.read_text(encoding="utf-8")) for k, p in src.items()}


def build(data: dict[str, dict], out_dir: Path) -> dict[str, int]:
    cat = data["catalog"]["catalog"]
    rows = []

    def walk(controls, family):
        for c in controls:
            withdrawn = any(p.get("name") == "status" and p.get("value") == "withdrawn" for p in c.get("props", []))
            rows.append((oscal_to_id(c["id"]), family, clean(c["title"]), "withdrawn" if withdrawn else ""))
            walk(c.get("controls", []), family)

    for g in cat["groups"]:
        walk(g["controls"], g["title"])
    fw = out_dir / "frameworks"
    with open(fw / "nist-800-53r5-controls.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["id", "family", "title", "status"])
        w.writerows(rows)

    baseline = {}
    for lv in ("LOW", "MODERATE", "HIGH"):
        prof = data[lv]["profile"]
        ids = [i for imp in prof["imports"] for ic in imp.get("include-controls", []) for i in ic.get("with-ids", [])]
        baseline[lv] = {oscal_to_id(i) for i in ids}
    with open(fw / "nist-800-53r5-baselines.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["id", "low", "moderate", "high"])
        for cid, *_ in rows:
            flags = ["Yes" if cid in baseline[lv] else "" for lv in ("LOW", "MODERATE", "HIGH")]
            if any(flags):
                w.writerow([cid, *flags])

    c171 = data["171r3"]["catalog"]
    res = {r["uuid"]: r for r in c171.get("back-matter", {}).get("resources", [])}
    n171 = 0
    with open(fw / "nist-sp800-171r3.csv", "w", newline="", encoding="utf-8") as f:
        w = csv.writer(f)
        w.writerow(["id", "family", "title", "status", "source_800_53"])
        for g in c171["groups"]:
            for c in g["controls"]:
                sid = next(p["value"] for p in c["props"] if p["name"] == "sort-id")
                withdrawn = any(p.get("name") == "status" and p.get("value") == "withdrawn" for p in c.get("props", []))
                src = []
                for link in c.get("links", []):
                    title = res.get(link.get("href", "").lstrip("#"), {}).get("title", "")
                    if re.fullmatch(r"[A-Z]{2}-\d+(\(\d+\))?", title):
                        src.append(label_to_id(title))
                w.writerow([sid, g["title"], clean(c["title"]), "withdrawn" if withdrawn else "", ";".join(src)])
                n171 += 0 if withdrawn else 1
    return {"controls": len(rows), "low": len(baseline["LOW"]), "moderate": len(baseline["MODERATE"]),
            "high": len(baseline["HIGH"]), "171r3_active": n171}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--from-dir", type=Path, help="directory holding the five OSCAL JSON files")
    ap.add_argument("--data-dir", type=Path, default=ROOT / "data")
    a = ap.parse_args(argv)

    src: dict[str, Path] = {}
    manifest = []
    if a.from_dir:
        for k, url in FILES.items():
            src[k] = a.from_dir / url.rsplit("/", 1)[1]
    else:
        import tempfile
        tmp = Path(tempfile.mkdtemp(prefix="oscal-"))
        for k, url in FILES.items():
            p = tmp / url.rsplit("/", 1)[1]
            with urllib.request.urlopen(url, timeout=120) as r:  # noqa: S310 (fixed https URLs)
                p.write_bytes(r.read())
            src[k] = p
    for k, p in src.items():
        b = p.read_bytes()
        manifest.append({"key": k, "url": FILES[k], "bytes": len(b), "sha256": hashlib.sha256(b).hexdigest()})
    counts = build(load(src), a.data_dir)
    (a.data_dir / "sources" / "oscal-manifest.json").write_text(
        json.dumps({"files": manifest, "counts": counts}, indent=2) + "\n", encoding="utf-8")
    print(json.dumps(counts))
    return 0


if __name__ == "__main__":
    sys.exit(main())
