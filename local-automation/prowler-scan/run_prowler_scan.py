#!/usr/bin/env python3
"""Read-only Prowler scan wrapper for local runs, with control evidence mapping.

Runs the open-source Prowler CLI (Apache-2.0, installed separately with pip)
against AWS, Azure, or Microsoft 365 and writes everything to --output-path:

  prowler/                       Prowler's own CSV, OCSF JSON, HTML, and per-framework
                                 compliance CSVs (SOC 2, NIST 800-53, CIS, ISO 27001)
  control-evidence-summary.csv   Repo controls (iam-audit-control-mapping.csv) with
                                 PASS / FAIL / NO DATA / MANUAL from mapped Prowler checks
  framework-requirements-summary.csv  Pass/fail/manual counts per framework requirement
  summary.json, manifest-sha256.txt

Read-only by construction: the wrapper builds the Prowler command itself from an
allowlist. It never passes --fixer (changes resources), --security-hub, --slack,
--shodan, --output-bucket (send data out), or --scan-secrets-validate (sends
discovered secrets to third parties). There is no pass-through for other flags.

Output must be outside this toolkit folder and outside any git working tree.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import shutil
import subprocess
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path

TOOL_NAME = "prowler-scan"
TOOL_VERSION = "0.1.0"
HERE = Path(__file__).resolve().parent
TOOLKIT_ROOT = HERE.parent  # local-automation/
CONTROL_MAP = HERE / "control-map.csv"
TESTED_PROWLER_VERSION = "5.54.0"

DEFAULT_COMPLIANCE = {
    "aws": ["soc2_aws", "nist_800_53_revision_5_aws", "cis_7.0_aws"],
    "azure": ["soc2_azure", "cis_6.0_azure", "iso27001_2022_azure"],
    "m365": ["cis_7.0_m365", "iso27001_2022_m365"],
}
AUTH_FLAGS = {
    "az-cli": "--az-cli-auth",
    "browser": "--browser-auth",
    "sp-env": "--sp-env-auth",
    "certificate": "--certificate-auth",
}
# Flags that change resources or send data outside the output folder. Never emitted.
FORBIDDEN_FLAGS = {
    "--fixer", "--fixer-config", "--security-hub", "-S", "--send-sh-only-fails",
    "--skip-sh-update", "--slack", "--shodan", "-N", "--output-bucket", "-B",
    "--output-bucket-no-assume", "-D", "--scan-secrets-validate",
}
OUTPUT_FORMATS = ["csv", "json-ocsf", "html"]
PROWLER_OK_EXIT_CODES = {0, 3}  # 3 means the scan ran and found FAIL results


class OutputPathError(ValueError):
    pass


def _is_within(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def resolve_output_dir(output_path: str, toolkit_root: Path = TOOLKIT_ROOT) -> Path:
    """Same rule as the other local-automation scripts: outside the toolkit and any git tree."""
    if not output_path or not str(output_path).strip():
        raise OutputPathError("--output-path is required.")
    out = Path(output_path).expanduser().resolve()
    root = toolkit_root.resolve()
    if _is_within(out, root):
        raise OutputPathError(f"Output path {out} is inside the toolkit folder {root}.")
    for candidate in [out, *out.parents]:
        if (candidate / ".git").exists():
            raise OutputPathError(f"Output path {out} is inside a git working tree ({candidate}).")
    return out


# --------------------------------------------------------------------------
# Command construction
# --------------------------------------------------------------------------

def build_command(args, prowler_dir: Path, prowler_bin: str = "prowler") -> list[str]:
    cmd = [prowler_bin, args.provider, "--no-banner",
           "--output-formats", *OUTPUT_FORMATS,
           "--output-directory", str(prowler_dir),
           "--output-filename", f"prowler-{args.provider}",
           "--compliance", *(args.compliance or DEFAULT_COMPLIANCE[args.provider])]

    if args.provider == "aws":
        if args.profile:
            cmd += ["--profile", args.profile]
        if args.region:
            cmd += ["--region", *args.region]
    else:
        auth = args.auth or "az-cli"
        cmd.append(AUTH_FLAGS[auth])
        if auth == "browser" and not args.tenant_id:
            raise SystemExit("--auth browser needs --tenant-id.")
        if args.tenant_id:
            cmd += ["--tenant-id", args.tenant_id]
        if args.provider == "azure" and args.subscription_id:
            cmd += ["--subscription-id", *args.subscription_id]
        if args.provider == "m365" and args.init_modules:
            cmd.append("--init-modules")

    if args.mutelist_file:
        cmd += ["--mutelist-file", args.mutelist_file]

    bad = FORBIDDEN_FLAGS.intersection(cmd)
    if bad:  # defensive: should be impossible with the code above
        raise RuntimeError(f"Refusing to run with forbidden flags: {sorted(bad)}")
    return cmd


# --------------------------------------------------------------------------
# Evidence mapping (pure functions, tested with synthetic data)
# --------------------------------------------------------------------------

def _read_semicolon_csv(path: Path) -> list[dict]:
    with open(path, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh, delimiter=";"))


def load_control_map(path: Path = CONTROL_MAP) -> list[dict]:
    with open(path, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


def _is_muted(row) -> bool:
    return str(row.get("MUTED", "")).strip().lower() == "true"


def summarize_controls(findings: list[dict], control_map: list[dict], provider: str,
                       evidence_file: str, max_resources: int = 10) -> list[dict]:
    """Roll Prowler findings up to the repo's control list for one provider."""
    by_check = defaultdict(list)
    for f in findings:
        by_check[f.get("CHECK_ID", "")].append(f)

    controls = {}
    for m in control_map:
        if m["provider"] not in (provider, "any"):
            continue
        key = m["control_ref"]
        c = controls.setdefault(key, {
            "control_ref": key, "control": m["control"], "soc2": m["soc2"],
            "nist_800_53": m["nist_800_53"], "provider": provider,
            "checks_mapped": [], "coverage": set(), "pass": 0, "fail": 0,
            "manual": 0, "muted": 0, "failing_resources": [],
        })
        c["coverage"].add(m["coverage"])
        check = m["prowler_check_id"]
        if not check:
            continue
        c["checks_mapped"].append(check)
        for f in by_check.get(check, []):
            if _is_muted(f):
                c["muted"] += 1
                continue
            status = str(f.get("STATUS", "")).upper()
            if status == "PASS":
                c["pass"] += 1
            elif status == "FAIL":
                c["fail"] += 1
                res = f.get("RESOURCE_UID") or f.get("RESOURCE_NAME") or ""
                if res and len(c["failing_resources"]) < max_resources:
                    c["failing_resources"].append(f"{check}:{res}")
            elif status == "MANUAL":
                c["manual"] += 1

    rows = []
    for c in controls.values():
        if not c["checks_mapped"]:
            status = "MANUAL"
        elif c["fail"]:
            status = "FAIL"
        elif c["pass"]:
            status = "PASS"
        elif c["manual"]:
            status = "MANUAL"
        else:
            status = "NO DATA"
        coverage = "manual" if c["coverage"] == {"manual"} else (
            "full" if c["coverage"] == {"full"} else "partial")
        rows.append({
            "control_ref": c["control_ref"], "control": c["control"], "soc2": c["soc2"],
            "nist_800_53": c["nist_800_53"], "provider": provider, "status": status,
            "automated_coverage": coverage, "pass": c["pass"], "fail": c["fail"],
            "manual": c["manual"], "muted": c["muted"],
            "checks_mapped": " ".join(c["checks_mapped"]),
            "failing_resources_sample": " | ".join(c["failing_resources"]),
            "evidence_file": evidence_file if c["checks_mapped"] else "",
        })
    return rows


def summarize_frameworks(compliance_dir: Path) -> list[dict]:
    """Pass/fail/manual per requirement from each Prowler compliance CSV."""
    rows = []
    if not compliance_dir.is_dir():
        return rows
    for path in sorted(compliance_dir.glob("*.csv")):
        counts = defaultdict(lambda: {"pass": 0, "fail": 0, "manual": 0, "muted": 0, "framework": "", "desc": ""})
        for r in _read_semicolon_csv(path):
            req = r.get("REQUIREMENTS_ID", "")
            c = counts[req]
            c["framework"] = " ".join(x for x in (r.get("FRAMEWORK", ""), r.get("VERSION", "")) if x) or path.stem
            c["desc"] = (r.get("REQUIREMENTS_DESCRIPTION", "") or "")[:200]
            if _is_muted(r):
                c["muted"] += 1
                continue
            st = str(r.get("STATUS", "")).upper()
            if st in ("PASS", "FAIL", "MANUAL"):
                c[st.lower()] += 1
        for req, c in counts.items():
            status = "FAIL" if c["fail"] else "PASS" if c["pass"] else "MANUAL" if c["manual"] else "NO DATA"
            rows.append({"source_file": path.name, "framework": c["framework"], "requirement_id": req,
                         "status": status, "pass": c["pass"], "fail": c["fail"], "manual": c["manual"],
                         "muted": c["muted"], "description": c["desc"]})
    return rows


# --------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------

def _write_csv(path: Path, rows: list[dict], fields: list[str]):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)


CONTROL_FIELDS = ["control_ref", "control", "soc2", "nist_800_53", "provider", "status",
                  "automated_coverage", "pass", "fail", "manual", "muted", "checks_mapped",
                  "failing_resources_sample", "evidence_file"]
FRAMEWORK_FIELDS = ["source_file", "framework", "requirement_id", "status", "pass", "fail",
                    "manual", "muted", "description"]


def map_evidence(run_dir: Path, provider: str) -> dict:
    prowler_dir = run_dir / "prowler"
    main_csv = prowler_dir / f"prowler-{provider}.csv"
    findings = _read_semicolon_csv(main_csv) if main_csv.exists() else []
    control_rows = summarize_controls(findings, load_control_map(), provider,
                                      main_csv.relative_to(run_dir).as_posix())
    _write_csv(run_dir / "control-evidence-summary.csv", control_rows, CONTROL_FIELDS)
    fw_rows = summarize_frameworks(prowler_dir / "compliance")
    _write_csv(run_dir / "framework-requirements-summary.csv", fw_rows, FRAMEWORK_FIELDS)
    statuses = defaultdict(int)
    for r in control_rows:
        statuses[r["status"]] += 1
    return {"findings_rows": len(findings), "controls": dict(statuses),
            "framework_requirements": len(fw_rows)}


def write_manifest(run_dir: Path):
    lines = []
    for p in sorted(run_dir.rglob("*")):
        if p.is_file() and p.name != "manifest-sha256.txt":
            lines.append(f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(run_dir).as_posix()}")
    (run_dir / "manifest-sha256.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")


def prowler_version(prowler_bin: str) -> str:
    try:
        out = subprocess.run([prowler_bin, "--version"], capture_output=True, text=True, timeout=120)
        return out.stdout.strip() or out.stderr.strip()
    except (OSError, subprocess.SubprocessError):
        return "unknown"


def build_parser():
    p = argparse.ArgumentParser(description="Read-only Prowler scan with control evidence mapping.")
    p.add_argument("provider", choices=sorted(DEFAULT_COMPLIANCE))
    p.add_argument("--output-path", required=True,
                   help="Approved folder for results. Must be outside this toolkit and any git repo.")
    p.add_argument("--compliance", nargs="+", help="Prowler framework names (default per provider).")
    p.add_argument("--profile", help="AWS profile (aws only).")
    p.add_argument("--region", nargs="+", help="AWS regions to scan (aws only; default all).")
    p.add_argument("--auth", choices=sorted(AUTH_FLAGS), help="Azure/M365 auth method (default az-cli).")
    p.add_argument("--tenant-id", help="Azure/M365 tenant (needed for --auth browser). Not stored.")
    p.add_argument("--subscription-id", nargs="+", help="Azure subscriptions (azure only).")
    p.add_argument("--init-modules", action="store_true", help="M365: let Prowler install its PowerShell modules.")
    p.add_argument("--mutelist-file", help="Prowler mutelist YAML for accepted risks.")
    p.add_argument("--prowler-bin", default="prowler", help="Path to the prowler executable.")
    p.add_argument("--dry-run", action="store_true", help="Print the Prowler command and exit.")
    p.add_argument("--map-only", help="Skip the scan; map an existing run folder that has a prowler/ subfolder.")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        out_root = resolve_output_dir(args.output_path)
    except OutputPathError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2

    now = datetime.now(timezone.utc).replace(microsecond=0)

    if args.map_only:
        run_dir = Path(args.map_only).resolve()
        if not _is_within(run_dir, out_root):
            print("ERROR: --map-only folder must be inside --output-path.", file=sys.stderr)
            return 2
        result = map_evidence(run_dir, args.provider)
        write_manifest(run_dir)
        print(json.dumps(result, indent=2))
        return 0

    run_dir = out_root / f"{TOOL_NAME}_{args.provider}_{now.strftime('%Y%m%dT%H%M%SZ')}"
    prowler_dir = run_dir / "prowler"
    cmd = build_command(args, prowler_dir, args.prowler_bin)

    if args.dry_run:
        print(" ".join(cmd))
        return 0
    if not shutil.which(args.prowler_bin) and not Path(args.prowler_bin).exists():
        print(f"ERROR: Prowler not found. Install with: python -m pip install --user prowler=={TESTED_PROWLER_VERSION}",
              file=sys.stderr)
        return 2

    prowler_dir.mkdir(parents=True, exist_ok=False)
    started = datetime.now(timezone.utc)
    rc = subprocess.run(cmd).returncode  # list args, no shell
    if rc not in PROWLER_OK_EXIT_CODES:
        print(f"ERROR: Prowler exited with code {rc}. Partial output is in {run_dir}.", file=sys.stderr)
        write_manifest(run_dir)
        return rc

    result = map_evidence(run_dir, args.provider)
    summary = {
        "tool": TOOL_NAME, "tool_version": TOOL_VERSION,
        "prowler_version": prowler_version(args.prowler_bin),
        "provider": args.provider, "run_utc": started.isoformat(),
        "finished_utc": datetime.now(timezone.utc).isoformat(),
        "command": cmd, "prowler_exit_code": rc, "mode": "read-only", **result,
    }
    (run_dir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    write_manifest(run_dir)
    print(f"{TOOL_NAME} {TOOL_VERSION}: run complete. Controls: {result['controls']}")
    print(f"Results: {run_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
