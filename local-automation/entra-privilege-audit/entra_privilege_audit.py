#!/usr/bin/env python3
"""Entra ID privileged access review, offline.

Compares who holds an Entra ID directory role (from an entra-id-evidence run)
against an approved access list that you keep yourself, and reports:

  EPA-01  role holder not on the approved list
  EPA-02  approval has expired
  EPA-03  approved entry with no matching role assignment (stale list entry)
  EPA-04  privileged user with no MFA method registered
  EPA-05  privileged user with no sign-in in the lookback window
  EPA-06  disabled account still holds a role
  EPA-07  guest account holds a role
  EPA-08  Global Administrator count outside the recommended range
  EPA-09  non-user principal (group or service principal) holds a role
  EPA-10  evidence gap: a check could not run because data was missing

This script makes no network calls and needs no credentials. It only reads the
files you point it at. The Graph calls happen in entra-id-evidence, which is
read-only.

All output goes to --output-path, which must be outside this toolkit folder and
outside any git working tree.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from datetime import date, datetime, timezone
from pathlib import Path

TOOL_NAME = "entra-privilege-audit"
TOOL_VERSION = "0.1.0"
TOOLKIT_ROOT = Path(__file__).resolve().parent.parent  # local-automation/

# Roles Microsoft marks as highest impact. A holder of one of these with no MFA
# or no approval is reported one severity higher.
CRITICAL_ROLES = {
    "global administrator",
    "privileged role administrator",
    "privileged authentication administrator",
    "security administrator",
    "conditional access administrator",
    "exchange administrator",
    "sharepoint administrator",
    "user administrator",
    "application administrator",
    "cloud application administrator",
    "hybrid identity administrator",
    "authentication administrator",
}

# Microsoft guidance: at least 2 Global Administrators (break-glass) and fewer than 5.
GA_MIN = 2
GA_MAX = 4

SEVERITY_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
FINDING_FIELDS = ["severity", "check_id", "principal", "role", "detail", "controls"]
ROSTER_FIELDS = [
    "role", "principal", "principal_type", "user_type", "account_enabled",
    "mfa_registered", "last_sign_in", "approved", "approval_expires",
]
APPROVED_FIELDS = ["role", "upn", "approved_by", "approved_on", "expires_on", "reference"]

# Control references, framework-native IDs (same style as grc-findings).
CONTROLS = {
    "EPA-01": "NIST-800-53-r5:AC-2;AC-6(7) | SOC2-TSC-2017:CC6.2;CC6.3",
    "EPA-02": "NIST-800-53-r5:AC-2(3);AC-6(7) | SOC2-TSC-2017:CC6.2",
    "EPA-03": "NIST-800-53-r5:AC-2 | SOC2-TSC-2017:CC6.2",
    "EPA-04": "NIST-800-53-r5:IA-2(1) | SOC2-TSC-2017:CC6.1",
    "EPA-05": "NIST-800-53-r5:AC-2(3);AC-6(7) | SOC2-TSC-2017:CC6.2",
    "EPA-06": "NIST-800-53-r5:AC-2 | SOC2-TSC-2017:CC6.2",
    "EPA-07": "NIST-800-53-r5:AC-6(5) | SOC2-TSC-2017:CC6.3",
    "EPA-08": "NIST-800-53-r5:AC-6(5) | SOC2-TSC-2017:CC6.3",
    "EPA-09": "NIST-800-53-r5:AC-6(7) | SOC2-TSC-2017:CC6.3",
    "EPA-10": "NIST-800-53-r5:AC-6(7) | SOC2-TSC-2017:CC6.3",
}


class InputError(ValueError):
    """Raised when an input file or output location is not usable."""


# --------------------------------------------------------------------------
# Output location guard (same rule as the other local-automation scripts)
# --------------------------------------------------------------------------

def _is_within(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def resolve_output_dir(output_path: str, toolkit_root: Path = TOOLKIT_ROOT) -> Path:
    if not output_path or not str(output_path).strip():
        raise InputError("--output-path is required.")
    out = Path(output_path).expanduser().resolve()
    root = toolkit_root.resolve()
    if _is_within(out, root):
        raise InputError(
            f"Output path {out} is inside the toolkit folder {root}. "
            "Choose an approved location outside it."
        )
    for candidate in [out, *out.parents]:
        if (candidate / ".git").exists():
            raise InputError(
                f"Output path {out} is inside a git working tree ({candidate}). "
                "Choose a location that is not under version control."
            )
    return out


# --------------------------------------------------------------------------
# Loading
# --------------------------------------------------------------------------

class _Row(dict):
    """CSV row whose column names match in any case. Export-Csv keeps Graph's PascalCase."""
    def __getitem__(self, k): return super().__getitem__(k.lower())
    def get(self, k, default=None): return super().get(k.lower(), default)
    def __contains__(self, k): return super().__contains__(k.lower())


def _read_csv(path: Path) -> list[dict]:
    # utf-8-sig strips the BOM that Windows PowerShell can add.
    with path.open(newline="", encoding="utf-8-sig") as fh:
        return [_Row({(k or "").strip().lower(): (v or "").strip() for k, v in row.items()}) for row in csv.DictReader(fh)]

def load_evidence(evidence_dir: Path) -> dict:
    """Load the files this audit needs from an entra-id-evidence run folder."""
    evidence_dir = Path(evidence_dir)
    roles_path = evidence_dir / "entra-admin-roles.csv"
    if not roles_path.is_file():
        raise InputError(f"{roles_path} not found. Point --evidence at an entra-id-evidence run folder.")
    data = {"roles": _read_csv(roles_path), "users": None, "mfa": None}
    for key, name in (("users", "entra-users.csv"), ("mfa", "entra-mfa-registration.csv")):
        p = evidence_dir / name
        # An empty file is treated as missing, so a failed export never reads as
        # "no one has MFA" (false positives) or "no users".
        if p.is_file():
            rows = _read_csv(p) if p.stat().st_size else []
            data[key] = rows or None
    return data


def load_approved(path: Path) -> list[dict]:
    path = Path(path)
    if not path.is_file():
        raise InputError(f"Approved access list {path} not found.")
    rows = _read_csv(path)
    missing = [f for f in ("role", "upn") if rows and f not in rows[0]]
    if missing:
        raise InputError(f"Approved access list is missing column(s): {', '.join(missing)}.")
    return rows


# --------------------------------------------------------------------------
# Analysis
# --------------------------------------------------------------------------

def parse_ts(value):
    text = (value or "").strip()
    if not text:
        return None
    if text.endswith("Z"):
        text = text[:-1] + "+00:00"
    try:
        dt = datetime.fromisoformat(text)
    except ValueError:
        # PowerShell Export-Csv may write en-US dates like 11/30/2026 14:05:00
        for fmt in ("%m/%d/%Y %H:%M:%S", "%m/%d/%Y %I:%M:%S %p", "%m/%d/%Y"):
            try:
                dt = datetime.strptime(text, fmt)
                break
            except ValueError:
                continue
        else:
            return None
    return dt if dt.tzinfo else dt.replace(tzinfo=timezone.utc)


def parse_day(value):
    text = (value or "").strip()
    if not text:
        return None
    try:
        return date.fromisoformat(text[:10])
    except ValueError:
        return None


def _key(text: str) -> str:
    return (text or "").strip().lower()


def _bool(value):
    v = _key(value)
    if v in ("true", "1", "yes"):
        return True
    if v in ("false", "0", "no"):
        return False
    return None


def _principal_type(row: dict) -> str:
    t = _key(row.get("type", ""))
    if t:
        return t.replace("#microsoft.graph.", "")
    # Older exports have no type column: a member with no UPN is not a user.
    return "user" if row.get("upn") else "unknown"


def _finding(severity, check_id, principal, role, detail):
    return {
        "severity": severity,
        "check_id": check_id,
        "principal": principal,
        "role": role,
        "detail": detail,
        "controls": CONTROLS[check_id],
    }


def _bump(severity: str) -> str:
    order = ["info", "low", "medium", "high", "critical"]
    return order[min(order.index(severity) + 1, len(order) - 1)]


def analyze(evidence: dict, approved: list[dict], now: datetime, inactive_days: int = 45):
    findings: list[dict] = []
    roster: list[dict] = []
    today = now.date()

    users = {_key(u.get("userPrincipalName")): u for u in (evidence.get("users") or [])}
    mfa = {_key(m.get("UserPrincipalName")): m for m in (evidence.get("mfa") or [])}
    have_users = evidence.get("users") is not None
    have_mfa = evidence.get("mfa") is not None
    have_sign_in = have_users and any(u.get("lastSignIn") for u in evidence["users"])

    approvals = {}
    for a in approved:
        approvals[(_key(a.get("role")), _key(a.get("upn")))] = a

    seen = set()
    privileged_users = set()
    ga_count = 0

    for r in evidence["roles"]:
        role = r.get("role", "")
        upn = r.get("upn", "")
        ptype = _principal_type(r)
        principal = upn or r.get("id", "") or "<unknown>"
        crit = _key(role) in CRITICAL_ROLES
        if _key(role) == "global administrator":
            ga_count += 1

        if ptype != "user":
            findings.append(_finding(
                "medium" if crit else "low", "EPA-09", principal, role,
                f"A {ptype} holds this role. Confirm the owner and why a non-user needs it.",
            ))

        # The approved list matches on UPN, or on object id for groups and service principals.
        k = (_key(role), _key(upn or r.get("id", "")))
        seen.add(k)
        approval = approvals.get(k)
        expires = parse_day(approval.get("expires_on")) if approval else None

        if approval is None:
            findings.append(_finding(
                "critical" if crit else "high", "EPA-01", principal, role,
                "Holds the role but is not on the approved access list.",
            ))
        elif expires and expires < today:
            findings.append(_finding(
                "high" if crit else "medium", "EPA-02", principal, role,
                f"Approval expired on {expires.isoformat()}. Re-approve or remove the role.",
            ))

        u = users.get(_key(upn)) if upn else None
        m = mfa.get(_key(upn)) if upn else None
        last = None
        if ptype == "user" and upn:
            privileged_users.add(_key(upn))
            if u is not None:
                if _bool(u.get("accountEnabled")) is False:
                    findings.append(_finding(
                        "medium", "EPA-06", principal, role,
                        "Account is disabled but still holds the role. Remove the assignment.",
                    ))
                if _key(u.get("userType")) == "guest":
                    findings.append(_finding(
                        "critical" if crit else "high", "EPA-07", principal, role,
                        "Guest account holds a directory role.",
                    ))
                last = max(
                    [t for t in (parse_ts(u.get("lastSignIn")), parse_ts(u.get("lastNonInteractiveSignIn"))) if t],
                    default=None,
                )

        roster.append({
            "role": role,
            "principal": principal,
            "principal_type": ptype,
            "user_type": (u or {}).get("userType", ""),
            "account_enabled": (u or {}).get("accountEnabled", ""),
            "mfa_registered": (m or {}).get("IsMfaRegistered", ""),
            "last_sign_in": last.isoformat() if last else "",
            "approved": "yes" if approval else "no",
            "approval_expires": expires.isoformat() if expires else "",
        })

    # Per privileged user checks, reported once per user, not once per role.
    roles_by_user: dict[str, list[str]] = {}
    for r in evidence["roles"]:
        if _principal_type(r) == "user" and r.get("upn"):
            roles_by_user.setdefault(_key(r["upn"]), []).append(r.get("role", ""))

    for upn_k in sorted(privileged_users):
        held = roles_by_user.get(upn_k, [])
        role_text = ";".join(sorted(set(held)))
        crit = any(_key(x) in CRITICAL_ROLES for x in held)
        u = users.get(upn_k)
        display = (u or {}).get("userPrincipalName") or next(
            (r["upn"] for r in evidence["roles"] if _key(r.get("upn")) == upn_k), upn_k)

        if have_mfa:
            m = mfa.get(upn_k)
            if m is None or _bool(m.get("IsMfaRegistered")) is not True:
                findings.append(_finding(
                    "critical" if crit else "high", "EPA-04", display, role_text,
                    "No MFA method registered for a privileged account.",
                ))

        if have_sign_in and u is not None and _bool(u.get("accountEnabled")) is not False:
            last = max(
                [t for t in (parse_ts(u.get("lastSignIn")), parse_ts(u.get("lastNonInteractiveSignIn"))) if t],
                default=None,
            )
            if last is None:
                findings.append(_finding(
                    "medium", "EPA-05", display, role_text,
                    "No sign-in recorded. Confirm the account is needed.",
                ))
            elif (now - last).days > inactive_days:
                findings.append(_finding(
                    "medium", "EPA-05", display, role_text,
                    f"Last sign-in {(now - last).days} days ago (threshold {inactive_days}).",
                ))

    for (role_k, upn_k), a in approvals.items():
        if (role_k, upn_k) not in seen:
            findings.append(_finding(
                "info", "EPA-03", a.get("upn", ""), a.get("role", ""),
                "On the approved list but holds no active assignment. Remove the entry, or check PIM eligible assignments.",
            ))

    if ga_count < GA_MIN or ga_count > GA_MAX:
        findings.append(_finding(
            "medium", "EPA-08", "<tenant>", "Global Administrator",
            f"{ga_count} Global Administrator assignment(s). Recommended range is {GA_MIN} to {GA_MAX}, "
            "including break-glass accounts.",
        ))

    if not have_mfa:
        findings.append(_finding("info", "EPA-10", "<tenant>", "",
                                 "entra-mfa-registration.csv missing, MFA check (EPA-04) not run."))
    if not have_users:
        findings.append(_finding("info", "EPA-10", "<tenant>", "",
                                 "entra-users.csv missing, account state checks (EPA-05, 06, 07) not run."))
    elif privileged_users and not privileged_users & users.keys():
        findings.append(_finding("info", "EPA-10", "<tenant>", "",
                                 "entra-users.csv has no row for any role holder (check its columns), "
                                 "account state checks (EPA-05, 06, 07) not run."))
    elif not have_sign_in:
        findings.append(_finding("info", "EPA-10", "<tenant>", "",
                                 "No sign-in activity in entra-users.csv (needs Entra ID P1 or P2 and "
                                 "AuditLog.Read.All), dormant account check (EPA-05) not run."))

    findings.sort(key=lambda f: (SEVERITY_ORDER[f["severity"]], f["check_id"], f["principal"], f["role"]))
    roster.sort(key=lambda r: (r["role"], r["principal"]))
    return findings, roster


# --------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------

def _write_csv(path: Path, fields, rows):
    with path.open("w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)


def write_outputs(out_root: Path, findings, roster, now: datetime, params: dict) -> Path:
    stamp = now.strftime("%Y%m%dT%H%M%SZ")
    run_dir = out_root / f"{TOOL_NAME}_{stamp}"
    run_dir.mkdir(parents=True, exist_ok=False)
    _write_csv(run_dir / "privilege-findings.csv", FINDING_FIELDS, findings)
    _write_csv(run_dir / "privileged-roster.csv", ROSTER_FIELDS, roster)
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITY_ORDER}
    summary = {
        "tool": TOOL_NAME,
        "tool_version": TOOL_VERSION,
        "run_utc": now.isoformat(),
        "mode": "offline, read-only",
        "parameters": params,
        "role_assignments": len(roster),
        "findings_total": len(findings),
        "findings_by_severity": counts,
        "findings_by_check": {c: sum(1 for f in findings if f["check_id"] == c) for c in CONTROLS},
    }
    (run_dir / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    lines = []
    for p in sorted(run_dir.iterdir()):
        if p.is_file():
            lines.append(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.name}")
    (run_dir / "manifest-sha256.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return run_dir


def build_parser():
    p = argparse.ArgumentParser(description="Offline Entra ID privileged access review.")
    p.add_argument("--evidence", required=True, help="An entra-id-evidence_* run folder.")
    p.add_argument("--approved", required=True, help="Your approved access list CSV (role, upn, ...).")
    p.add_argument("--output-path", required=True, help="Approved folder outside this toolkit and any git tree.")
    p.add_argument("--inactive-days", type=int, default=45, help="Dormant threshold for privileged accounts (default 45).")
    return p


def main(argv=None, now: datetime | None = None) -> int:
    args = build_parser().parse_args(argv)
    now = now or datetime.now(timezone.utc)
    try:
        out_root = resolve_output_dir(args.output_path)
        evidence = load_evidence(Path(args.evidence))
        approved = load_approved(Path(args.approved))
    except InputError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    findings, roster = analyze(evidence, approved, now, args.inactive_days)
    out_root.mkdir(parents=True, exist_ok=True)
    run_dir = write_outputs(out_root, findings, roster, now, {
        "evidence_folder": Path(args.evidence).name,
        "inactive_days": args.inactive_days,
    })
    worst = next((s for s in SEVERITY_ORDER if any(f["severity"] == s for f in findings)), "none")
    print(f"{TOOL_NAME} {TOOL_VERSION}: {len(roster)} role assignments, {len(findings)} findings "
          f"(highest: {worst}). Results: {run_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
