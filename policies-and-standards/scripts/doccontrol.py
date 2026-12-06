#!/usr/bin/env python3
"""Document control for policies, standards and procedures. Pack v1.0.

Reads every Markdown file under documents/, checks its YAML front matter against
schema/document.schema.json and the cross-document rules below, and writes
index.json, the machine-readable feed that GRC platform reads.

Rules (errors fail the run):
  - front matter present, parses, and matches the JSON Schema
  - id prefix matches type (POL policy, STD standard, PRO procedure)
  - file name starts with the id
  - ids are unique
  - hierarchy: policy has no parent; standard points to a policy;
    procedure points to a policy or a standard; the parent must exist
  - a live document (not retired) cannot point to a retired parent
  - an approved document cannot point to a parent that is not approved
  - approved and retired documents carry an effective date and a next review date,
    and are version 1.0.0 or later
  - next review date falls after the effective date
  - newest change log entry (first in the list) matches the document version,
    and change log versions are unique
  - control ids exist in the NIST SP 800-53 r5 catalog (when the catalog is found)
  - placeholders ({{NAME}}) are ones listed in placeholders.yaml
  - index.json is up to date (with --check-index)

Warnings (fail only with the flag named):
  - approved document past its next review date (--fail-on-overdue)
  - approved document due for review within 30 days
  - placeholders still in documents (--strict, for adopters after setup)
  - approved document with no mapped controls

Offline. Reads files only. No network, no secrets.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import hashlib
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

import yaml
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parent.parent
REPO_ROOT = ROOT.parent
DEFAULT_DOCS = ROOT / "documents"
DEFAULT_SCHEMA = ROOT / "schema" / "document.schema.json"
DEFAULT_INDEX = ROOT / "index.json"
DEFAULT_PLACEHOLDERS = ROOT / "placeholders.yaml"
DEFAULT_CATALOG = (
    REPO_ROOT / "compliance-automation" / "control-crosswalk" / "data" / "frameworks" / "nist-800-53r5-controls.csv"
)

INDEX_FORMAT = "doccontrol-index/v1"
PREFIX = {"policy": "POL", "standard": "STD", "procedure": "PRO"}
ALLOWED_PARENT_TYPES = {"policy": set(), "standard": {"policy"}, "procedure": {"policy", "standard"}}
DUE_SOON_DAYS = 30
FRONT_MATTER = re.compile(r"\A---\r?\n(.*?)\r?\n---\r?\n", re.DOTALL)
PLACEHOLDER = re.compile(r"\{\{\s*([A-Z0-9_]+)\s*\}\}")


class _Loader(yaml.SafeLoader):
    """SafeLoader that keeps dates as strings, so the schema sees exactly what was written."""


_Loader.yaml_implicit_resolvers = {
    key: [(tag, rx) for tag, rx in resolvers if tag != "tag:yaml.org,2002:timestamp"]
    for key, resolvers in yaml.SafeLoader.yaml_implicit_resolvers.items()
}


@dataclass
class Doc:
    path: Path
    rel: str
    meta: dict
    body: str
    sha256: str


@dataclass
class Report:
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)

    def error(self, where: str, msg: str) -> None:
        self.errors.append(f"{where}: {msg}")

    def warn(self, where: str, msg: str) -> None:
        self.warnings.append(f"{where}: {msg}")


def semver(v: str) -> tuple[int, int, int]:
    major, minor, patch = (int(x) for x in v.split("."))
    return major, minor, patch


def parse_date(value: str | None) -> dt.date | None:
    if value is None:
        return None
    try:
        return dt.date.fromisoformat(value)
    except ValueError:
        return None


def load_catalog(path: Path) -> set[str] | None:
    if not path.is_file():
        return None
    with path.open(newline="", encoding="utf-8") as fh:
        return {row["id"].strip() for row in csv.DictReader(fh) if row.get("id")}


def load_placeholders(path: Path) -> dict[str, str]:
    if not path.is_file():
        return {}
    data = yaml.load(path.read_text(encoding="utf-8"), Loader=_Loader) or {}
    return {str(k): str(v) for k, v in (data.get("placeholders") or {}).items()}


def load_documents(docs_dir: Path, base: Path, report: Report) -> list[Doc]:
    docs: list[Doc] = []
    for path in sorted(docs_dir.rglob("*.md")):
        if path.name.lower() == "readme.md":
            continue
        raw = path.read_bytes()
        rel = path.relative_to(base).as_posix()
        text = raw.decode("utf-8")
        match = FRONT_MATTER.match(text)
        if not match:
            report.error(rel, "no YAML front matter (file must start with a --- block)")
            continue
        try:
            meta = yaml.load(match.group(1), Loader=_Loader)
        except yaml.YAMLError as exc:
            report.error(rel, f"front matter does not parse: {exc}")
            continue
        if not isinstance(meta, dict):
            report.error(rel, "front matter must be a mapping")
            continue
        docs.append(Doc(path, rel, meta, text[match.end():], hashlib.sha256(raw).hexdigest()))
    return docs


def check_document(doc: Doc, validator: Draft202012Validator, catalog: set[str] | None,
                   placeholders: dict[str, str], strict: bool, report: Report) -> bool:
    """Single-document checks. Returns False when the schema fails (cross checks are skipped)."""
    where = doc.rel
    schema_errors = sorted(validator.iter_errors(doc.meta), key=lambda e: list(e.path))
    for err in schema_errors:
        field_path = ".".join(str(p) for p in err.path) or "(root)"
        report.error(where, f"schema: {field_path}: {err.message}")
    if schema_errors:
        return False

    m = doc.meta
    if not m["id"].startswith(PREFIX[m["type"]] + "-"):
        report.error(where, f"id {m['id']} does not match type {m['type']} (expected prefix {PREFIX[m['type']]})")
    if not doc.path.name.startswith(m["id"]):
        report.error(where, f"file name must start with the id {m['id']}")

    if m["type"] == "policy" and m["parent"] is not None:
        report.error(where, "a policy cannot have a parent")
    if m["type"] != "policy" and m["parent"] is None:
        report.error(where, f"a {m['type']} must name its parent")

    effective = parse_date(m["effective_date"])
    review = parse_date(m["next_review_date"])
    for name in ("effective_date", "next_review_date"):
        if m[name] is not None and parse_date(m[name]) is None:
            report.error(where, f"{name} {m[name]} is not a real date")
    if m["status"] in ("approved", "retired"):
        if m["effective_date"] is None:
            report.error(where, f"{m['status']} document needs an effective_date")
        if m["next_review_date"] is None and m["status"] == "approved":
            report.error(where, "approved document needs a next_review_date")
        if semver(m["version"])[0] < 1:
            report.error(where, f"{m['status']} document must be version 1.0.0 or later (is {m['version']})")
    if effective and review and review <= effective:
        report.error(where, "next_review_date must be after effective_date")

    log_versions = [entry["version"] for entry in m["change_log"]]
    if log_versions[0] != m["version"]:
        report.error(where, f"newest change_log entry is {log_versions[0]}, document version is {m['version']}")
    if len(set(log_versions)) != len(log_versions):
        report.error(where, "change_log has duplicate versions")
    for entry in m["change_log"]:
        if parse_date(entry["date"]) is None:
            report.error(where, f"change_log date {entry['date']} is not a real date")

    if catalog is not None:
        for control in m["controls"]:
            if control not in catalog:
                report.error(where, f"control {control} is not in the NIST SP 800-53 r5 catalog")
    if m["status"] == "approved" and not m["controls"]:
        report.warn(where, "approved document maps no controls")

    found = set(PLACEHOLDER.findall(doc.body)) | set(PLACEHOLDER.findall(json.dumps(m)))
    unknown = sorted(found - set(placeholders))
    if unknown:
        report.error(where, f"unknown placeholders {', '.join(unknown)} (add them to placeholders.yaml)")
    known = sorted(found & set(placeholders))
    if known and strict:
        report.error(where, f"placeholders not replaced: {', '.join(known)}")
    return True


def check_collection(docs: list[Doc], today: dt.date, fail_on_overdue: bool, report: Report) -> None:
    by_id: dict[str, Doc] = {}
    for doc in docs:
        doc_id = doc.meta["id"]
        if doc_id in by_id:
            report.error(doc.rel, f"duplicate id {doc_id} (also in {by_id[doc_id].rel})")
            continue
        by_id[doc_id] = doc

    for doc in docs:
        m = doc.meta
        parent_id = m["parent"]
        if parent_id is not None:
            parent = by_id.get(parent_id)
            if parent is None:
                report.error(doc.rel, f"parent {parent_id} does not exist")
            else:
                pm = parent.meta
                if pm["type"] not in ALLOWED_PARENT_TYPES[m["type"]]:
                    report.error(doc.rel, f"a {m['type']} cannot sit under a {pm['type']} ({parent_id})")
                if pm["status"] == "retired" and m["status"] != "retired":
                    report.error(doc.rel, f"parent {parent_id} is retired; retire or re-parent this document")
                elif m["status"] == "approved" and pm["status"] != "approved":
                    report.error(doc.rel, f"approved document under parent {parent_id} that is {pm['status']}")

        if m["status"] == "approved":
            review = parse_date(m["next_review_date"])
            if review is None:
                continue
            if review < today:
                msg = f"review overdue since {review.isoformat()} (owner: {m['owner']})"
                (report.error if fail_on_overdue else report.warn)(doc.rel, msg)
            elif (review - today).days <= DUE_SOON_DAYS:
                report.warn(doc.rel, f"review due {review.isoformat()} (owner: {m['owner']})")


def build_index(docs: list[Doc]) -> dict:
    children: dict[str, list[str]] = {}
    for doc in docs:
        if doc.meta["parent"]:
            children.setdefault(doc.meta["parent"], []).append(doc.meta["id"])
    controls: dict[str, list[str]] = {}
    entries = []
    for doc in sorted(docs, key=lambda d: d.meta["id"]):
        m = doc.meta
        for control in m["controls"]:
            controls.setdefault(control, []).append(m["id"])
        entries.append({
            "id": m["id"],
            "type": m["type"],
            "title": m["title"],
            "owner": m["owner"],
            "approver": m["approver"],
            "version": m["version"],
            "status": m["status"],
            "effective_date": m["effective_date"],
            "next_review_date": m["next_review_date"],
            "parent": m["parent"],
            "children": sorted(children.get(m["id"], [])),
            "controls": list(m["controls"]),
            "path": doc.rel,
            "sha256": doc.sha256,
            "change_log": m["change_log"],
        })
    return {
        "format": INDEX_FORMAT,
        "control_framework": "NIST SP 800-53 Rev 5",
        "document_count": len(entries),
        "documents": entries,
        "controls": {k: sorted(v) for k, v in sorted(controls.items())},
    }


def render_index(index: dict) -> str:
    return json.dumps(index, indent=2, ensure_ascii=False) + "\n"


def run(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Validate controlled documents and build index.json. Pack v1.0.")
    ap.add_argument("--docs", type=Path, default=DEFAULT_DOCS, help="documents folder")
    ap.add_argument("--schema", type=Path, default=DEFAULT_SCHEMA)
    ap.add_argument("--catalog", type=Path, default=DEFAULT_CATALOG,
                    help="800-53 r5 catalog CSV with an id column; skipped with a warning if missing")
    ap.add_argument("--placeholders", type=Path, default=DEFAULT_PLACEHOLDERS)
    ap.add_argument("--index", type=Path, default=DEFAULT_INDEX, help="index.json path")
    ap.add_argument("--write-index", action="store_true", help="write index.json after a clean run")
    ap.add_argument("--check-index", action="store_true", help="fail if index.json is missing or stale")
    ap.add_argument("--fail-on-overdue", action="store_true", help="treat overdue reviews as errors")
    ap.add_argument("--strict", action="store_true", help="treat placeholders left in documents as errors")
    ap.add_argument("--today", type=dt.date.fromisoformat, default=dt.date.today(), help="override today (YYYY-MM-DD)")
    args = ap.parse_args(argv)

    report = Report()
    docs_dir = args.docs.resolve()
    base = docs_dir.parent
    validator = Draft202012Validator(json.loads(args.schema.read_text(encoding="utf-8")))
    catalog = load_catalog(args.catalog)
    if catalog is None:
        report.warn(str(args.catalog), "800-53 catalog not found; control ids checked for format only")
    placeholders = load_placeholders(args.placeholders)

    docs = load_documents(docs_dir, base, report)
    valid = [d for d in docs if check_document(d, validator, catalog, placeholders, args.strict, report)]
    check_collection(valid, args.today, args.fail_on_overdue, report)

    index_text = render_index(build_index(valid))
    if args.check_index and not report.errors:
        current = args.index.read_text(encoding="utf-8") if args.index.is_file() else None
        if current != index_text:
            report.error(args.index.name, "index.json is stale; run scripts/doccontrol.py --write-index and commit it")

    for w in report.warnings:
        print(f"WARNING {w}")
    for e in report.errors:
        print(f"ERROR   {e}")
    print(f"Pack v1.0 doccontrol: {len(docs)} documents, {len(report.errors)} errors, {len(report.warnings)} warnings")

    if report.errors:
        return 1
    if args.write_index:
        args.index.write_text(index_text, encoding="utf-8", newline="\n")
        print(f"Wrote {args.index}")
    return 0


if __name__ == "__main__":
    sys.exit(run())
