#!/usr/bin/env python3
"""Read-only AWS IAM audit for local runs.

Collects and analyzes, without changing anything in the account:
  1. IAM credential report: root keys and MFA, console users without MFA,
     access key age, unused keys and passwords.
  2. Privileged principals: users, groups, and roles with AdministratorAccess,
     IAMFullAccess, PowerUserAccess, or policies that allow "*" or "iam:*" on "*".
  3. Unused access: roles with no recorded use in the lookback window.
  4. IAM Access Analyzer: whether an analyzer exists in the region, and its
     ACTIVE findings.

All output goes to --output-path, which must be outside this toolkit folder and
outside any git working tree. Nothing is written anywhere else.

Credentials come from the standard AWS credential chain (aws sso login, an
AWS_PROFILE, or environment variables). This script never reads, stores, or
prints secrets.

Use --offline-input DIR to analyze saved or synthetic exports with no AWS calls.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import io
import json
import sys
import time
import urllib.parse
from datetime import datetime, timedelta, timezone
from pathlib import Path

TOOL_NAME = "aws-iam-audit"
TOOL_VERSION = "0.1.0"
TOOLKIT_ROOT = Path(__file__).resolve().parent.parent  # local-automation/

PRIVILEGED_MANAGED_POLICIES = {
    "arn:aws:iam::aws:policy/AdministratorAccess": "AdministratorAccess",
    "arn:aws:iam::aws:policy/IAMFullAccess": "IAMFullAccess",
    "arn:aws:iam::aws:policy/PowerUserAccess": "PowerUserAccess",
}

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

FINDING_FIELDS = ["severity", "check_id", "principal_type", "principal", "arn", "detail"]
PRIVILEGED_FIELDS = ["principal_type", "principal", "arn", "privilege", "source", "last_used"]


class OutputPathError(ValueError):
    """Raised when the requested output location is not allowed."""


# --------------------------------------------------------------------------
# Output location guard
# --------------------------------------------------------------------------

def _is_within(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def resolve_output_dir(output_path: str, toolkit_root: Path = TOOLKIT_ROOT) -> Path:
    """Return the resolved output folder, or raise OutputPathError.

    Rules: the folder must be outside the toolkit folder and must not sit inside
    a git working tree, so evidence can never be committed by accident.
    """
    if not output_path or not str(output_path).strip():
        raise OutputPathError("--output-path is required.")
    out = Path(output_path).expanduser().resolve()
    root = toolkit_root.resolve()
    if _is_within(out, root):
        raise OutputPathError(
            f"Output path {out} is inside the toolkit folder {root}. "
            "Choose an approved location outside it."
        )
    for candidate in [out, *out.parents]:
        if (candidate / ".git").exists():
            raise OutputPathError(
                f"Output path {out} is inside a git working tree ({candidate}). "
                "Choose a location that is not under version control."
            )
    return out


# --------------------------------------------------------------------------
# Parsing helpers
# --------------------------------------------------------------------------

def parse_ts(value):
    """Parse an AWS timestamp (datetime or ISO string). Return None for N/A values."""
    if value is None:
        return None
    if isinstance(value, datetime):
        return value if value.tzinfo else value.replace(tzinfo=timezone.utc)
    text = str(value).strip()
    if text in ("", "N/A", "no_information", "not_supported"):
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def _days_since(ts, now):
    return None if ts is None else (now - ts).days


def _is_true(value) -> bool:
    return str(value).strip().lower() == "true"


def parse_credential_report(csv_text: str) -> list[dict]:
    return list(csv.DictReader(io.StringIO(csv_text)))


def _load_doc(doc):
    """Policy documents may arrive as dicts or URL-encoded JSON strings."""
    if isinstance(doc, dict):
        return doc
    if isinstance(doc, str):
        return json.loads(urllib.parse.unquote(doc))
    return {}


def _as_list(value):
    if value is None:
        return []
    return value if isinstance(value, list) else [value]


def broad_statements(doc) -> list[str]:
    """Return reasons a policy document grants broad privilege."""
    reasons = []
    for stmt in _as_list(_load_doc(doc).get("Statement")):
        if stmt.get("Effect") != "Allow":
            continue
        resources = _as_list(stmt.get("Resource"))
        all_resources = "*" in resources
        if "NotAction" in stmt:
            reasons.append("Allow with NotAction")
            continue
        actions = [a.lower() for a in _as_list(stmt.get("Action"))]
        if all_resources and ("*" in actions or "*:*" in actions):
            reasons.append('Allow "*" on "*"')
        elif all_resources and "iam:*" in actions:
            reasons.append('Allow "iam:*" on "*"')
    return sorted(set(reasons))


# --------------------------------------------------------------------------
# Analysis (pure functions, tested with synthetic data)
# --------------------------------------------------------------------------

def _finding(severity, check_id, ptype, principal, arn, detail):
    return {
        "severity": severity,
        "check_id": check_id,
        "principal_type": ptype,
        "principal": principal,
        "arn": arn,
        "detail": detail,
    }


def analyze_credential_report(rows, now, key_max_age_days=90, unused_days=90):
    findings = []
    for row in rows:
        user, arn = row.get("user", ""), row.get("arn", "")
        is_root = user == "<root_account>"
        ptype = "root" if is_root else "user"

        if is_root:
            if not _is_true(row.get("mfa_active")):
                findings.append(_finding("critical", "ROOT_NO_MFA", ptype, user, arn,
                                         "Root account has no MFA device."))
            for n in ("1", "2"):
                if _is_true(row.get(f"access_key_{n}_active")):
                    findings.append(_finding("critical", "ROOT_ACCESS_KEY_ACTIVE", ptype, user, arn,
                                             f"Root access key {n} is active."))
            last = _days_since(parse_ts(row.get("password_last_used")), now)
            if last is not None and last <= 30:
                findings.append(_finding("medium", "ROOT_RECENTLY_USED", ptype, user, arn,
                                         f"Root password used {last} days ago."))
            continue

        if _is_true(row.get("password_enabled")):
            if not _is_true(row.get("mfa_active")):
                findings.append(_finding("high", "CONSOLE_USER_NO_MFA", ptype, user, arn,
                                         "Console password enabled with no MFA."))
            last_pw = parse_ts(row.get("password_last_used"))
            created = parse_ts(row.get("user_creation_time"))
            ref = last_pw or created
            age = _days_since(ref, now)
            if age is not None and age > unused_days:
                what = "last used" if last_pw else "never used, created"
                findings.append(_finding("medium", "CONSOLE_PASSWORD_UNUSED", ptype, user, arn,
                                         f"Console password {what} {age} days ago."))

        for n in ("1", "2"):
            if not _is_true(row.get(f"access_key_{n}_active")):
                continue
            rotated = parse_ts(row.get(f"access_key_{n}_last_rotated"))
            age = _days_since(rotated, now)
            if age is not None and age > key_max_age_days:
                findings.append(_finding("medium", "ACCESS_KEY_OLD", ptype, user, arn,
                                         f"Access key {n} is {age} days old (limit {key_max_age_days})."))
            used = parse_ts(row.get(f"access_key_{n}_last_used_date"))
            ref = used or rotated
            idle = _days_since(ref, now)
            if idle is not None and idle > unused_days:
                what = "last used" if used else "never used, issued"
                findings.append(_finding("medium", "ACCESS_KEY_UNUSED", ptype, user, arn,
                                         f"Access key {n} {what} {idle} days ago."))
    return findings


def _policy_index(auth):
    """Map customer managed policy ARN to its default version document."""
    index = {}
    for pol in auth.get("Policies", []):
        for ver in pol.get("PolicyVersionList", []):
            if ver.get("IsDefaultVersion"):
                index[pol.get("Arn")] = ver.get("Document")
    return index


def _privileges(attached, inline, policy_index, inline_key):
    """Return list of (privilege, source) for one principal's own policies."""
    found = []
    for pol in attached or []:
        arn = pol.get("PolicyArn")
        if arn in PRIVILEGED_MANAGED_POLICIES:
            found.append((PRIVILEGED_MANAGED_POLICIES[arn], f"managed:{pol.get('PolicyName')}"))
        elif arn in policy_index:
            for reason in broad_statements(policy_index[arn]):
                found.append((reason, f"managed:{pol.get('PolicyName')}"))
    for pol in inline or []:
        for reason in broad_statements(pol.get(inline_key)):
            found.append((reason, f"inline:{pol.get('PolicyName')}"))
    return found


def analyze_privileged(auth, now, unused_days=90):
    """Return (privileged_rows, findings) from get-account-authorization-details output."""
    pindex = _policy_index(auth)
    rows, findings = [], []

    group_privs = {}
    for g in auth.get("GroupDetailList", []):
        privs = _privileges(g.get("AttachedManagedPolicies"), g.get("GroupPolicyList"), pindex, "PolicyDocument")
        group_privs[g.get("GroupName")] = privs
        for priv, src in privs:
            rows.append({"principal_type": "group", "principal": g.get("GroupName"), "arn": g.get("Arn"),
                         "privilege": priv, "source": src, "last_used": ""})

    for u in auth.get("UserDetailList", []):
        privs = _privileges(u.get("AttachedManagedPolicies"), u.get("UserPolicyList"), pindex, "PolicyDocument")
        for grp in u.get("GroupList", []):
            privs += [(p, f"group:{grp}/{s}") for p, s in group_privs.get(grp, [])]
        for priv, src in privs:
            rows.append({"principal_type": "user", "principal": u.get("UserName"), "arn": u.get("Arn"),
                         "privilege": priv, "source": src, "last_used": ""})
        if privs:
            findings.append(_finding("high", "PRIVILEGED_IAM_USER", "user", u.get("UserName"), u.get("Arn"),
                                     "Long-lived IAM user holds broad privilege ("
                                     + "; ".join(sorted({p for p, _ in privs}))
                                     + "). Prefer federated roles."))

    for r in auth.get("RoleDetailList", []):
        if str(r.get("Path", "")).startswith("/aws-service-role/"):
            continue
        privs = _privileges(r.get("AttachedManagedPolicies"), r.get("RolePolicyList"), pindex, "PolicyDocument")
        last_used_ts = parse_ts((r.get("RoleLastUsed") or {}).get("LastUsedDate"))
        created = parse_ts(r.get("CreateDate"))
        idle = _days_since(last_used_ts or created, now)
        for priv, src in privs:
            rows.append({"principal_type": "role", "principal": r.get("RoleName"), "arn": r.get("Arn"),
                         "privilege": priv, "source": src,
                         "last_used": last_used_ts.isoformat() if last_used_ts else "never"})
        if idle is not None and idle > unused_days:
            what = "last used" if last_used_ts else "never used, created"
            sev, check = ("high", "PRIVILEGED_ROLE_UNUSED") if privs else ("low", "ROLE_UNUSED")
            findings.append(_finding(sev, check, "role", r.get("RoleName"), r.get("Arn"),
                                     f"Role {what} {idle} days ago."))
    return rows, findings


def analyze_access_analyzer(analyzers, aa_findings):
    findings = []
    if not analyzers:
        findings.append(_finding("medium", "ACCESS_ANALYZER_NONE", "account", "", "",
                                 "No IAM Access Analyzer in this region."))
        return findings
    for f in aa_findings:
        if str(f.get("status", "")).upper() != "ACTIVE":
            continue
        ftype = f.get("findingType", "ExternalAccess")
        sev = "high" if ftype == "ExternalAccess" else "medium"
        findings.append(_finding(sev, f"ACCESS_ANALYZER_{ftype}", str(f.get("resourceType", "")),
                                 str(f.get("resource", "")), str(f.get("resource", "")),
                                 f"Active Access Analyzer finding {f.get('id', '')} from {f.get('analyzer', '')}."))
    return findings


def run_analysis(raw, now, key_max_age_days=90, unused_days=90):
    findings = analyze_credential_report(raw["credential_report"], now, key_max_age_days, unused_days)
    priv_rows, priv_findings = analyze_privileged(raw["authorization_details"], now, unused_days)
    findings += priv_findings
    findings += analyze_access_analyzer(raw["analyzers"], raw["access_analyzer_findings"])
    findings.sort(key=lambda f: (SEVERITY_ORDER.get(f["severity"], 9), f["check_id"], f["principal"]))
    return findings, priv_rows


# --------------------------------------------------------------------------
# Collection (read-only AWS calls)
# --------------------------------------------------------------------------

def collect_live(profile=None, region=None):
    """Collect raw data with read-only API calls. Requires boto3."""
    try:
        import boto3  # imported here so offline runs and tests do not need it
    except ImportError:
        sys.exit("boto3 is not installed. Run: python -m pip install --user boto3")

    session = boto3.Session(profile_name=profile, region_name=region)
    identity = session.client("sts").get_caller_identity()
    iam = session.client("iam")

    # GenerateCredentialReport only (re)builds the account's report; it changes no access.
    for _ in range(15):
        if iam.generate_credential_report().get("State") == "COMPLETE":
            break
        time.sleep(2)
    report_csv = iam.get_credential_report()["Content"].decode("utf-8")

    auth = {"UserDetailList": [], "GroupDetailList": [], "RoleDetailList": [], "Policies": []}
    pager = iam.get_paginator("get_account_authorization_details")
    for page in pager.paginate(Filter=["User", "Group", "Role", "LocalManagedPolicy"]):
        for key in auth:
            auth[key].extend(page.get(key, []))

    aa = session.client("accessanalyzer")
    analyzers = []
    for page in aa.get_paginator("list_analyzers").paginate():
        analyzers.extend(page.get("analyzers", []))
    aa_findings = []
    for an in analyzers:
        for page in aa.get_paginator("list_findings_v2").paginate(
                analyzerArn=an["arn"], filter={"status": {"eq": ["ACTIVE"]}}):
            for f in page.get("findings", []):
                f["analyzer"] = an.get("name", "")
                aa_findings.append(f)

    return {
        "account_id": identity.get("Account", ""),
        "caller_arn": identity.get("Arn", ""),
        "region": session.region_name or "",
        "credential_report_csv": report_csv,
        "credential_report": parse_credential_report(report_csv),
        "authorization_details": auth,
        "analyzers": analyzers,
        "access_analyzer_findings": aa_findings,
    }


def load_offline(input_dir):
    d = Path(input_dir)
    report_csv = (d / "credential-report.csv").read_text(encoding="utf-8")
    aa_path = d / "access-analyzer.json"
    aa = json.loads(aa_path.read_text(encoding="utf-8")) if aa_path.exists() else {}
    return {
        "account_id": "offline",
        "caller_arn": "offline",
        "region": aa.get("region", ""),
        "credential_report_csv": report_csv,
        "credential_report": parse_credential_report(report_csv),
        "authorization_details": json.loads((d / "account-authorization-details.json").read_text(encoding="utf-8")),
        "analyzers": aa.get("analyzers", []),
        "access_analyzer_findings": aa.get("findings", []),
    }


# --------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------

def _write_csv(path, fields, rows):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)


def write_outputs(out_root: Path, raw, findings, priv_rows, now, params):
    run_dir = out_root / f"{TOOL_NAME}_{now.strftime('%Y%m%dT%H%M%SZ')}"
    (run_dir / "raw").mkdir(parents=True, exist_ok=False)

    (run_dir / "raw" / "credential-report.csv").write_text(raw["credential_report_csv"], encoding="utf-8")
    (run_dir / "raw" / "account-authorization-details.json").write_text(
        json.dumps(raw["authorization_details"], indent=2, default=str), encoding="utf-8")
    (run_dir / "raw" / "access-analyzer.json").write_text(
        json.dumps({"region": raw["region"], "analyzers": raw["analyzers"],
                    "findings": raw["access_analyzer_findings"]}, indent=2, default=str), encoding="utf-8")
    _write_csv(run_dir / "findings.csv", FINDING_FIELDS, findings)
    _write_csv(run_dir / "privileged-principals.csv", PRIVILEGED_FIELDS, priv_rows)

    counts = {s: 0 for s in SEVERITY_ORDER}
    for f in findings:
        counts[f["severity"]] = counts.get(f["severity"], 0) + 1
    summary = {
        "tool": TOOL_NAME,
        "tool_version": TOOL_VERSION,
        "run_utc": now.isoformat(),
        "account_id": raw["account_id"],
        "caller_arn": raw["caller_arn"],
        "region": raw["region"],
        "parameters": params,
        "finding_counts": counts,
        "privileged_principal_rows": len(priv_rows),
        "mode": "read-only",
    }
    (run_dir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")

    lines = []
    for p in sorted(run_dir.rglob("*")):
        if p.is_file():
            digest = hashlib.sha256(p.read_bytes()).hexdigest()
            lines.append(f"{digest}  {p.relative_to(run_dir).as_posix()}")
    (run_dir / "manifest-sha256.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return run_dir, counts


def build_parser():
    p = argparse.ArgumentParser(description="Read-only AWS IAM audit. Writes evidence to --output-path only.")
    p.add_argument("--output-path", required=True,
                   help="Approved folder for results. Must be outside this toolkit and outside any git repo.")
    p.add_argument("--profile", help="AWS CLI profile name (optional; default credential chain otherwise).")
    p.add_argument("--region", help="Region for Access Analyzer (IAM itself is global).")
    p.add_argument("--key-max-age-days", type=int, default=90)
    p.add_argument("--unused-days", type=int, default=90)
    p.add_argument("--offline-input", help="Analyze saved or synthetic exports from this folder; no AWS calls.")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        out_root = resolve_output_dir(args.output_path)
    except OutputPathError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    now = datetime.now(timezone.utc).replace(microsecond=0)
    raw = load_offline(args.offline_input) if args.offline_input else collect_live(args.profile, args.region)
    findings, priv_rows = run_analysis(raw, now, args.key_max_age_days, args.unused_days)
    params = {"key_max_age_days": args.key_max_age_days, "unused_days": args.unused_days,
              "offline": bool(args.offline_input)}
    run_dir, counts = write_outputs(out_root, raw, findings, priv_rows, now, params)

    print(f"{TOOL_NAME} {TOOL_VERSION}: read-only run complete.")
    print("Findings: " + ", ".join(f"{k} {v}" for k, v in counts.items()))
    print(f"Results: {run_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
