#!/usr/bin/env python3
"""Convert local-automation run folders into GRC Findings (JSON Lines).

Reads the output of aws-iam-audit or prowler-scan and writes grc-findings.jsonl
into that same run folder: one Finding document per resource, following the
Finding contract from GRCEngClub/claude-grc-engineering (MIT, see
THIRD_PARTY_NOTICES.md). Each resource gets one evaluation per control:

  SOC2-TSC-2017    e.g. CC6.1     from prowler-scan/control-map.csv
  NIST-800-53-r5   e.g. IA-2(1)   from prowler-scan/control-map.csv
  LOCAL-RUNBOOK    e.g. 1, 9, obs the IAM Quarterly Access Audit control number
  PROWLER          the Prowler check ID (prowler-scan runs only)

Control IDs are framework-native, so the file can be joined to any crosswalk that
uses SOC 2 TSC or NIST 800-53 IDs. No crosswalk is built here.

Offline only: no network, no cloud calls. Writes only inside the run folder,
which must be outside this toolkit and outside any git working tree.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import sys
from collections import OrderedDict
from datetime import datetime, timezone
from pathlib import Path

TOOL_VERSION = "0.1.0"
SCHEMA_VERSION = "1.0.0"
HERE = Path(__file__).resolve().parent
TOOLKIT_ROOT = HERE.parent
CONTROL_MAP = TOOLKIT_ROOT / "prowler-scan" / "control-map.csv"
OUTPUT_NAME = "grc-findings.jsonl"

# aws-iam-audit check -> runbook control number(s) in control-map.csv
AWS_IAM_AUDIT_CONTROLS = {
    "ROOT_NO_MFA": ["2"],
    "ROOT_ACCESS_KEY_ACTIVE": ["2"],
    "ROOT_RECENTLY_USED": ["3"],
    "CONSOLE_USER_NO_MFA": ["1"],
    "CONSOLE_PASSWORD_UNUSED": ["4"],
    "ACCESS_KEY_UNUSED": ["5"],
    "ACCESS_KEY_OLD": ["6"],
    "PRIVILEGED_IAM_USER": ["9", "12"],
    "PRIVILEGED_ROLE_UNUSED": ["9"],
    "ROLE_UNUSED": ["4"],
    # Access Analyzer checks have no runbook control yet; they keep the LOCAL id only.
}

PROWLER_STATUS = {"PASS": "pass", "FAIL": "fail", "MANUAL": "inconclusive"}
SEVERITIES = {"critical", "high", "medium", "low", "info"}


class PathError(ValueError):
    pass


def _is_within(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def check_run_dir(run_dir: str, toolkit_root: Path = TOOLKIT_ROOT) -> Path:
    path = Path(run_dir).expanduser().resolve()
    if not path.is_dir():
        raise PathError(f"{path} is not a folder.")
    if _is_within(path, toolkit_root.resolve()):
        raise PathError(f"{path} is inside the toolkit folder. Run folders live in the approved output location.")
    for candidate in [path, *path.parents]:
        if (candidate / ".git").exists():
            raise PathError(f"{path} is inside a git working tree ({candidate}).")
    return path


# --------------------------------------------------------------------------
# Control map
# --------------------------------------------------------------------------

def load_control_index(path: Path = CONTROL_MAP):
    """Return (by_ref, by_check): runbook ref -> control info, Prowler check -> refs."""
    by_ref, by_check = {}, {}
    with open(path, newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            ref = row["control_ref"]
            by_ref.setdefault(ref, {"control": row["control"], "soc2": row["soc2"], "nist": row["nist_800_53"]})
            if row["prowler_check_id"]:
                by_check.setdefault(row["prowler_check_id"], [])
                if ref not in by_check[row["prowler_check_id"]]:
                    by_check[row["prowler_check_id"]].append(ref)
    return by_ref, by_check


def _split_ids(text: str) -> list[str]:
    return [t.strip() for t in str(text).split(",") if t.strip()]


def control_evaluations(refs, by_ref, base: dict) -> list[dict]:
    """One evaluation per framework control ID, de-duplicated, for the given runbook refs."""
    out, seen = [], set()
    for ref in refs:
        info = by_ref.get(ref)
        if not info:
            continue
        pairs = [("LOCAL-RUNBOOK", ref)]
        pairs += [("SOC2-TSC-2017", c) for c in _split_ids(info["soc2"])]
        pairs += [("NIST-800-53-r5", c) for c in _split_ids(info["nist"])]
        for fw, cid in pairs:
            if (fw, cid) in seen:
                continue
            seen.add((fw, cid))
            out.append({"control_framework": fw, "control_id": cid, **base})
    return out


# --------------------------------------------------------------------------
# Helpers
# --------------------------------------------------------------------------

def _snake(text: str) -> str:
    text = re.sub(r"[^0-9A-Za-z]+", "_", text)
    text = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", text)
    return re.sub(r"_+", "_", text).strip("_").lower()


def _severity(value: str) -> str:
    v = str(value or "").strip().lower()
    if v == "informational":
        return "info"
    return v if v in SEVERITIES else "info"


def _doc(source, source_version, run_id, collected_at, resource, evaluations, metadata):
    return {
        "schema_version": SCHEMA_VERSION,
        "source": source,
        "source_version": source_version,
        "run_id": run_id,
        "collected_at": collected_at,
        "resource": resource,
        "evaluations": evaluations,
        "metadata": metadata,
    }


# --------------------------------------------------------------------------
# aws-iam-audit
# --------------------------------------------------------------------------

def _iam_resource(row, account_id):
    ptype = row.get("principal_type", "")
    arn = row.get("arn") or None
    if ptype in ("root", "user", "role", "group"):
        rtype = f"aws_iam_{ptype}"
    elif ptype == "account":
        rtype = "aws_account"
    else:
        rtype = _snake(ptype.replace("::", "_")) or "aws_resource"
    rid = row.get("principal") or arn or account_id or "account"
    return {"type": rtype, "id": rid, "arn": arn if arn and arn.startswith("arn:") else None,
            "region": None, "account_id": account_id or None}


def from_aws_iam_audit(run_dir: Path, by_ref) -> list[dict]:
    summary = json.loads((run_dir / "summary.json").read_text(encoding="utf-8"))
    account_id = str(summary.get("account_id", "")) or None
    collected_at = summary.get("run_utc") or datetime.now(timezone.utc).isoformat()
    run_id = f"aws-iam-audit-{run_dir.name}"
    docs = OrderedDict()
    with open(run_dir / "findings.csv", newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            res = _iam_resource(row, account_id)
            key = (res["type"], res["id"])
            base = {"status": "fail", "severity": _severity(row["severity"]),
                    "message": f"{row['check_id']}: {row['detail']}",
                    "evidence_refs": ["findings.csv", "manifest-sha256.txt"]}
            evals = [{"control_framework": "LOCAL-AWS-IAM-AUDIT", "control_id": row["check_id"], **base}]
            evals += control_evaluations(AWS_IAM_AUDIT_CONTROLS.get(row["check_id"], []), by_ref, base)
            if key not in docs:
                docs[key] = _doc("aws-iam-audit", summary.get("tool_version", TOOL_VERSION), run_id, collected_at,
                                 res, [], {"note": "aws-iam-audit reports failures only; absence is not a pass."})
            docs[key]["evaluations"].extend(evals)
    return list(docs.values())


# --------------------------------------------------------------------------
# prowler-scan
# --------------------------------------------------------------------------

def from_prowler_scan(run_dir: Path, by_ref, by_check) -> list[dict]:
    csv_files = sorted((run_dir / "prowler").glob("prowler-*.csv"))
    if not csv_files:
        raise PathError(f"No prowler-*.csv in {run_dir / 'prowler'}.")
    summary_path = run_dir / "summary.json"
    summary = json.loads(summary_path.read_text(encoding="utf-8")) if summary_path.exists() else {}
    prowler_version = str(summary.get("prowler_version") or "unknown").replace("Prowler ", "")
    run_id = f"prowler-scan-{run_dir.name}"
    docs = OrderedDict()
    for path in csv_files:
        rel = path.relative_to(run_dir).as_posix()
        with open(path, newline="", encoding="utf-8") as fh:
            for row in csv.DictReader(fh, delimiter=";"):
                status_raw = str(row.get("STATUS", "")).upper()
                muted = str(row.get("MUTED", "")).strip().lower() == "true"
                status = "skipped" if muted else PROWLER_STATUS.get(status_raw, "inconclusive")
                severity = _severity(row.get("SEVERITY")) if status == "fail" else "info"
                msg = row.get("STATUS_EXTENDED") or row.get("CHECK_ID", "")
                if muted:
                    msg = f"Muted by mutelist (accepted risk), raw status {status_raw}. {msg}"
                base = {"status": status, "severity": severity, "message": msg, "evidence_refs": [rel]}
                check = row.get("CHECK_ID", "")
                evals = [{"control_framework": "PROWLER", "control_id": check, **base}]
                evals += control_evaluations(by_check.get(check, []), by_ref, base)

                provider = str(row.get("PROVIDER", "")).lower() or "cloud"
                rtype = _snake(row.get("RESOURCE_TYPE", "")) or f"{provider}_resource"
                if not rtype.startswith(provider):
                    rtype = f"{provider}_{rtype}"
                uid = row.get("RESOURCE_UID") or row.get("RESOURCE_NAME") or check
                res = {"type": rtype, "id": uid,
                       "arn": uid if uid.startswith("arn:") else None,
                       "uri": None if uid.startswith("arn:") else uid,
                       "region": row.get("REGION") or None,
                       "account_id": row.get("ACCOUNT_UID") or None}
                key = (rtype, uid)
                if key not in docs:
                    collected = row.get("TIMESTAMP", "")
                    try:
                        collected = datetime.fromisoformat(collected).replace(tzinfo=timezone.utc).isoformat()
                    except ValueError:
                        collected = summary.get("run_utc") or datetime.now(timezone.utc).isoformat()
                    docs[key] = _doc("prowler", prowler_version, run_id, collected, res, [],
                                     {"wrapper": "local-automation/prowler-scan"})
                docs[key]["evaluations"].extend(evals)
    return list(docs.values())


# --------------------------------------------------------------------------
# Main
# --------------------------------------------------------------------------

STATUS_RANK = {"fail": 0, "inconclusive": 1, "pass": 2, "skipped": 3, "not_applicable": 4}
SEVERITY_RANK = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}


def merge_evaluations(evals: list[dict]) -> list[dict]:
    """Collapse evaluations of the same control on one resource: worst status wins.

    Several checks can map to one control (for example root MFA and root keys both
    map to CC6.1), so a resource could otherwise carry CC6.1 as both pass and fail.
    """
    merged = OrderedDict()
    for e in evals:
        key = (e["control_framework"], e["control_id"])
        cur = merged.get(key)
        if cur is None:
            merged[key] = {**e, "evidence_refs": list(e.get("evidence_refs", []))}
            continue
        if STATUS_RANK.get(e["status"], 9) < STATUS_RANK.get(cur["status"], 9):
            cur["status"] = e["status"]
        if SEVERITY_RANK.get(e.get("severity", "info"), 9) < SEVERITY_RANK.get(cur.get("severity", "info"), 9):
            cur["severity"] = e["severity"]
        if e.get("message") and e["message"] not in cur.get("message", ""):
            cur["message"] = f"{cur.get('message', '')} | {e['message']}".strip(" |")
        for ref in e.get("evidence_refs", []):
            if ref not in cur["evidence_refs"]:
                cur["evidence_refs"].append(ref)
    out = list(merged.values())
    for e in out:
        if e["status"] != "fail":
            e["severity"] = "info"
    return out


def detect_kind(run_dir: Path) -> str:
    if (run_dir / "prowler").is_dir():
        return "prowler-scan"
    if (run_dir / "findings.csv").exists() and (run_dir / "privileged-principals.csv").exists():
        return "aws-iam-audit"
    raise PathError(f"{run_dir} does not look like an aws-iam-audit or prowler-scan run folder.")


def refresh_manifest(run_dir: Path):
    manifest = run_dir / "manifest-sha256.txt"
    lines = []
    for p in sorted(run_dir.rglob("*")):
        if p.is_file() and p != manifest:
            lines.append(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(run_dir).as_posix()}")
    manifest.write_text("\n".join(lines) + "\n", encoding="utf-8")


def convert(run_dir: Path) -> tuple[Path, int]:
    by_ref, by_check = load_control_index()
    kind = detect_kind(run_dir)
    docs = from_prowler_scan(run_dir, by_ref, by_check) if kind == "prowler-scan" else from_aws_iam_audit(run_dir, by_ref)
    for d in docs:
        d["evaluations"] = merge_evaluations(d["evaluations"])
    out = run_dir / OUTPUT_NAME
    with open(out, "w", encoding="utf-8") as fh:
        for d in docs:
            fh.write(json.dumps(d, sort_keys=False) + "\n")
    refresh_manifest(run_dir)
    return out, len(docs)


def main(argv=None):
    p = argparse.ArgumentParser(description="Convert a local-automation run folder into GRC Findings JSONL.")
    p.add_argument("run_folder", help="An aws-iam-audit_* or prowler-scan_* folder in your approved output location.")
    args = p.parse_args(argv)
    try:
        run_dir = check_run_dir(args.run_folder)
        out, n = convert(run_dir)
    except PathError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print(f"Wrote {n} Finding documents to {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
