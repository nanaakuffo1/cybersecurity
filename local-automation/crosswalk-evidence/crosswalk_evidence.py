#!/usr/bin/env python3
"""Feed GRC Findings from local scans into a copy of the Control Readiness Crosswalk.

Pack v1.0. Offline: no network and no cloud calls. It reads one or more run folders that
already hold grc-findings.jsonl (made by ../grc-findings/to_grc_findings.py), reads a local
copy of the crosswalk workbook, and writes a NEW workbook plus a rollup into a timestamped
folder under --output-path. The input workbook is never modified.

What it adds to the Control Register (columns after the template's last column):
  Automated Coverage            full / partial from prowler-scan/control-map.csv, or
                                "Manual evidence needed" when no scanner check maps to the control
  Auto Result - System A/B      Pass, Fail, Partial, Inconclusive, Skipped (muted),
                                No failures reported (fail-only source), Not scanned in these runs,
                                Manual evidence needed
  Auto Detail - System A/B      pass / fail / inconclusive / skipped counts and resources
  Auto Run (UTC) - System A/B   latest collected_at across the runs used
  Auto Evidence - System A/B    run folder, file and SHA-256 of grc-findings.jsonl
  Accept Auto? - System A/B     Yes / No, set by you; kept across runs
  Auto vs Manual - System A/B   formula that flags disagreement with the manual Met? column

Manual status stays authoritative. The tool never changes Impl. Status or Evidence Status unless
you pass --apply-accepted, and then only for rows you marked Accept Auto? = Yes whose result is
Pass with full coverage. Every such change is listed in summary.json and the Change Log tab.

Usage
  python crosswalk_evidence.py --workbook "<evidence folder>/Control_Readiness_Crosswalk.xlsx" \
      --run "<evidence folder>/prowler-scan_aws_20261205T070000Z" --system A \
      --output-path "<evidence folder>"
"""
from __future__ import annotations

import argparse
import csv
import hashlib
import json
import sys
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOOLKIT_ROOT = HERE.parent
sys.path.insert(0, str(TOOLKIT_ROOT / "grc-findings"))

import to_grc_findings as grc  # noqa: E402  (sibling folder in the same toolkit copy)

TOOL_VERSION = "0.1.0"
PACK = "Pack v1.0"
FRAMEWORK = "NIST-800-53-r5"
REGISTER = "Control Register"
RUNS_TAB = "Automated Evidence"
FIRST_ROW, HEADER_ROW = 5, 4
STATUS_COLS = {"A": ("S", "T", "U", "AD"), "B": ("V", "W", "X", "AE")}  # impl, evidence, met, evidence URL
COVERAGE_RANK = {"full": 2, "partial": 1}
MANUAL_NEEDED = "Manual evidence needed"
NOT_SCANNED = "Not scanned in these runs"
FAIL_ONLY_CLEAN = "No failures reported (fail-only source)"


class InputError(ValueError):
    pass


# ----------------------------------------------------------------------------------- guards


def check_output_path(path: str, toolkit_root: Path = TOOLKIT_ROOT) -> Path:
    p = Path(path).expanduser().resolve()
    if not p.is_dir():
        raise InputError(f"{p} is not a folder. Create the approved output folder first.")
    if grc._is_within(p, toolkit_root.resolve()):
        raise InputError(f"{p} is inside the toolkit folder. Use the approved evidence location.")
    for c in [p, *p.parents]:
        if (c / ".git").exists():
            raise InputError(f"{p} is inside a git working tree ({c}).")
    return p


def check_workbook(path: str) -> Path:
    p = Path(path).expanduser().resolve()
    if not p.is_file() or p.suffix.lower() != ".xlsx":
        raise InputError(f"{p} is not an .xlsx file.")
    for c in p.parents:
        if (c / ".git").exists():
            raise InputError(f"{p} is inside a git working tree ({c}). Work on a copy in the evidence location.")
    return p


def verify_findings(run_dir: Path) -> tuple[Path, str]:
    """Return the findings file and its SHA-256, checked against the run's manifest when present."""
    f = run_dir / grc.OUTPUT_NAME
    if not f.is_file():
        raise InputError(f"No {grc.OUTPUT_NAME} in {run_dir}. Run grc-findings/to_grc_findings.py on it first.")
    digest = hashlib.sha256(f.read_bytes()).hexdigest()
    manifest = run_dir / "manifest-sha256.txt"
    if manifest.is_file():
        listed = {ln.split("  ", 1)[1].strip(): ln.split("  ", 1)[0] for ln in manifest.read_text(encoding="utf-8").splitlines()
                  if "  " in ln}
        if listed.get(grc.OUTPUT_NAME) not in (None, digest):
            raise InputError(f"{f} does not match manifest-sha256.txt. The evidence may have changed since the run.")
    return f, digest


# ----------------------------------------------------------------------------------- rollup


def coverage_by_control(control_map: Path = grc.CONTROL_MAP) -> dict[str, str]:
    """800-53 id -> best coverage of any scanner check mapped to it (full or partial)."""
    out: dict[str, str] = {}
    with open(control_map, newline="", encoding="utf-8") as fh:
        for row in csv.DictReader(fh):
            cov = row.get("coverage", "").strip().lower()
            if not row.get("prowler_check_id") or cov not in COVERAGE_RANK:
                continue
            for cid in grc._split_ids(row["nist_800_53"]):
                if COVERAGE_RANK[cov] > COVERAGE_RANK.get(out.get(cid, ""), 0):
                    out[cid] = cov
    return out


def fail_only_controls() -> set[str]:
    """800-53 ids that aws-iam-audit can report on (it reports failures only)."""
    by_ref, _ = grc.load_control_index()
    ids = set()
    for refs in grc.AWS_IAM_AUDIT_CONTROLS.values():
        for ref in refs:
            ids.update(grc._split_ids(by_ref.get(ref, {}).get("nist", "")))
    return ids


def load_runs(run_dirs: list[Path]) -> tuple[list[dict], list[dict]]:
    runs, docs = [], []
    for rd in run_dirs:
        f, digest = verify_findings(rd)
        lines = [json.loads(ln) for ln in f.read_text(encoding="utf-8").splitlines() if ln.strip()]
        sources = sorted({d["source"] for d in lines})
        collected = max((d["collected_at"] for d in lines), default="")
        runs.append({"run_folder": rd.name, "file": grc.OUTPUT_NAME, "sha256": digest, "documents": len(lines),
                     "sources": sources, "collected_at": collected,
                     "evidence_ref": f"{rd.name}/{grc.OUTPUT_NAME} sha256:{digest}"})
        for d in lines:
            docs.append({**d, "_run": rd.name})
    return runs, docs


def rollup(docs: list[dict], runs: list[dict], coverage: dict[str, str], fail_only: set[str]) -> dict[str, dict]:
    per: dict[str, dict] = {}
    for d in docs:
        for e in d["evaluations"]:
            if e["control_framework"] != FRAMEWORK:
                continue
            r = per.setdefault(e["control_id"], {"pass": 0, "fail": 0, "inconclusive": 0, "skipped": 0,
                                                 "not_applicable": 0, "resources": set(), "runs": set(),
                                                 "collected_at": ""})
            r[e["status"]] += 1
            r["resources"].add(d["resource"]["id"])
            r["runs"].add(d["_run"])
            r["collected_at"] = max(r["collected_at"], d["collected_at"])
    fail_only_run = any(set(r["sources"]) == {"aws-iam-audit"} for r in runs)
    ref_by_run = {r["run_folder"]: r["evidence_ref"] for r in runs}
    latest = max((r["collected_at"] for r in runs), default="")
    out = {}
    for cid in set(per) | set(coverage) | (fail_only if fail_only_run else set()):
        r = per.get(cid)
        if r is None:
            if fail_only_run and cid in fail_only:
                res = FAIL_ONLY_CLEAN
                ev = "; ".join(x["evidence_ref"] for x in runs if set(x["sources"]) == {"aws-iam-audit"})
                out[cid] = {"result": res, "detail": "aws-iam-audit lists failures only; absence is not a pass",
                            "run": latest, "evidence": ev}
            else:
                out[cid] = {"result": NOT_SCANNED, "detail": "", "run": "", "evidence": ""}
            continue
        if r["fail"]:
            res = "Fail"
        elif r["pass"] and r["inconclusive"]:
            res = "Partial"
        elif r["pass"]:
            res = "Pass"
        elif r["inconclusive"]:
            res = "Inconclusive"
        elif r["skipped"]:
            res = "Skipped (muted)"
        else:
            res = "Not applicable"
        detail = (f"{r['pass']} pass, {r['fail']} fail, {r['inconclusive']} inconclusive, {r['skipped']} skipped "
                  f"across {len(r['resources'])} resources")
        out[cid] = {"result": res, "detail": detail, "run": r["collected_at"],
                    "evidence": "; ".join(ref_by_run[x] for x in sorted(r["runs"]))}
    return out


# ---------------------------------------------------------------------------------- workbook


def auto_headers(system: str) -> list[str]:
    return [f"Auto Result - System {system}", f"Auto Detail - System {system}", f"Auto Run (UTC) - System {system}",
            f"Auto Evidence - System {system}", f"Accept Auto? - System {system}", f"Auto vs Manual - System {system}"]


def ensure_columns(ws) -> dict[str, int]:
    """Find or append the automated-evidence columns. Returns header -> column number."""
    from copy import copy
    heads = {ws.cell(HEADER_ROW, c).value: c for c in range(1, ws.max_column + 1) if ws.cell(HEADER_ROW, c).value}
    wanted = ["Automated Coverage"] + auto_headers("A") + auto_headers("B")
    src = ws.cell(HEADER_ROW, 1)
    nxt = max(heads.values()) + 1
    for h in wanted:
        if h not in heads:
            c = ws.cell(HEADER_ROW, nxt, h)
            c.font, c.fill, c.alignment, c.border = copy(src.font), copy(src.fill), copy(src.alignment), copy(src.border)
            ws.column_dimensions[c.column_letter].width = 40 if "Evidence" in h or "Detail" in h else 18
            heads[h] = nxt
            nxt += 1
    return heads


def write_register(wb, system: str, roll: dict, coverage: dict[str, str], apply_accepted: bool, run_label: str):
    from openpyxl.utils import get_column_letter
    from openpyxl.worksheet.datavalidation import DataValidation
    ws = wb[REGISTER]
    heads = ensure_columns(ws)
    impl, evid, met, url = STATUS_COLS[system]
    res_h, det_h, run_h, ev_h, acc_h, cmp_h = auto_headers(system)
    last = ws.max_row
    while last >= FIRST_ROW and not ws.cell(last, 1).value:
        last -= 1
    changes, counts = [], {}
    for r in range(FIRST_ROW, last + 1):
        cid = str(ws.cell(r, 1).value).strip()
        cov = coverage.get(cid)
        ws.cell(r, heads["Automated Coverage"], cov.capitalize() if cov else MANUAL_NEEDED)
        info = roll.get(cid) or {"result": MANUAL_NEEDED, "detail": "", "run": "", "evidence": ""}
        if info["result"] == NOT_SCANNED and not cov:
            info = {**info, "result": MANUAL_NEEDED}
        ws.cell(r, heads[res_h], info["result"])
        ws.cell(r, heads[det_h], info["detail"] or None)
        ws.cell(r, heads[run_h], info["run"] or None)
        ws.cell(r, heads[ev_h], info["evidence"] or None)
        counts[info["result"]] = counts.get(info["result"], 0) + 1
        res_c = get_column_letter(heads[res_h])
        acc_c = get_column_letter(heads[acc_h])
        ws.cell(r, heads[cmp_h],
                f'=IF({res_c}{r}="Fail",IF({met}{r}="Met","Conflict: manual Met, scan Fail","Scan Fail"),'
                f'IF(AND({res_c}{r}="Pass",{met}{r}<>"Met"),IF({acc_c}{r}="Yes","Accepted, rerun with --apply-accepted",'
                f'"Scan Pass, manual not Met"),""))')
        accepted = str(ws.cell(r, heads[acc_h]).value or "").strip().lower() == "yes"
        if apply_accepted and accepted and info["result"] == "Pass" and cov == "full":
            before = (ws[f"{impl}{r}"].value, ws[f"{evid}{r}"].value)
            if before != ("Implemented", "Accepted"):
                ws[f"{impl}{r}"].value, ws[f"{evid}{r}"].value = "Implemented", "Accepted"
                if not ws[f"{url}{r}"].value:
                    ws[f"{url}{r}"].value = info["evidence"]
                changes.append({"control": cid, "system": system, "from": list(before),
                                "to": ["Implemented", "Accepted"], "evidence": info["evidence"]})
    col = get_column_letter(heads[acc_h])
    if not any(str(dv.sqref) == f"{col}{FIRST_ROW}:{col}{last}" for dv in ws.data_validations.dataValidation):
        dv = DataValidation(type="list", formula1="=YesNo", allow_blank=True)
        dv.add(f"{col}{FIRST_ROW}:{col}{last}")
        ws.add_data_validation(dv)
    return counts, changes


def write_runs_tab(wb, runs: list[dict], system: str, stamp: str):
    if RUNS_TAB in wb.sheetnames:
        ws = wb[RUNS_TAB]
    else:
        idx = wb.sheetnames.index("Change Log") if "Change Log" in wb.sheetnames else len(wb.sheetnames)
        ws = wb.create_sheet(RUNS_TAB, idx)
        ws["A1"] = "Automated evidence runs"
        ws["A2"] = (f"Written by local-automation/crosswalk-evidence ({PACK}). One row per run folder used. "
                    "Evidence stays in the approved location; this tab only references it by file name and SHA-256.")
        for i, h in enumerate(["Loaded (UTC)", "System", "Run folder", "Sources", "Collected at", "Documents",
                               "File", "SHA-256"], 1):
            ws.cell(4, i, h)
    r = 5
    while ws.cell(r, 1).value:
        r += 1
    for run in runs:
        for i, v in enumerate([stamp, system, run["run_folder"], ", ".join(run["sources"]), run["collected_at"],
                               run["documents"], run["file"], run["sha256"]], 1):
            ws.cell(r, i, v)
        r += 1


def log_change(wb, stamp: str, system: str, runs: list[dict], changes: list[dict]):
    if "Change Log" not in wb.sheetnames:
        return
    ws = wb["Change Log"]
    r = 4
    while ws.cell(r, 1).value not in (None, ""):
        r += 1
    what = f"Automated evidence for System {system} from {len(runs)} run(s)"
    if changes:
        what += f"; set Implemented/Accepted on {len(changes)} accepted control(s): " + ", ".join(c["control"] for c in changes)
    for i, v in enumerate([stamp[:10], "crosswalk_evidence.py", REGISTER, "", what, f"Automated ({PACK})"], 1):
        ws.cell(r, i, v)


# ------------------------------------------------------------------------------------- main


def run(workbook: Path, run_dirs: list[Path], system: str, out_root: Path, apply_accepted: bool = False,
        now: datetime | None = None) -> Path:
    import openpyxl
    now = now or datetime.now(timezone.utc)
    stamp = now.strftime("%Y%m%dT%H%M%SZ")
    runs, docs = load_runs(run_dirs)
    coverage = coverage_by_control()
    roll = rollup(docs, runs, coverage, fail_only_controls())
    wb = openpyxl.load_workbook(workbook)
    if REGISTER not in wb.sheetnames:
        raise InputError(f"{workbook} has no '{REGISTER}' tab; is this the crosswalk workbook?")
    counts, changes = write_register(wb, system, roll, coverage, apply_accepted, stamp)
    write_runs_tab(wb, runs, system, now.isoformat())
    log_change(wb, now.isoformat(), system, runs, changes)

    out = out_root / f"crosswalk-evidence_{stamp}"
    out.mkdir()
    wb.save(out / f"{workbook.stem}_evidence_{stamp}.xlsx")
    with open(out / "evidence-rollup.csv", "w", newline="", encoding="utf-8") as fh:
        w = csv.writer(fh)
        w.writerow(["control_id", "system", "coverage", "result", "detail", "run_utc", "evidence"])
        for cid in sorted(roll):
            i = roll[cid]
            w.writerow([cid, system, coverage.get(cid, "none"), i["result"], i["detail"], i["run"], i["evidence"]])
    summary = {"tool": "crosswalk-evidence", "tool_version": TOOL_VERSION, "pack": PACK, "run_utc": now.isoformat(),
               "system": system, "input_workbook": workbook.name, "apply_accepted": apply_accepted,
               "runs": runs, "result_counts": counts, "accepted_changes": changes}
    (out / "summary.json").write_text(json.dumps(summary, indent=2) + "\n", encoding="utf-8")
    grc.refresh_manifest(out)
    return out


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--workbook", required=True, help="local copy of the crosswalk .xlsx (outside any git folder)")
    ap.add_argument("--run", action="append", required=True, help="run folder holding grc-findings.jsonl; repeatable")
    ap.add_argument("--system", choices=["A", "B"], required=True, help="which system the runs scanned")
    ap.add_argument("--output-path", required=True, help="approved evidence folder; a timestamped subfolder is created")
    ap.add_argument("--apply-accepted", action="store_true",
                    help="set Implemented/Accepted for rows marked Accept Auto? = Yes with a full-coverage Pass")
    a = ap.parse_args(argv)
    try:
        out_root = check_output_path(a.output_path)
        wb = check_workbook(a.workbook)
        run_dirs = [grc.check_run_dir(r) for r in a.run]
        out = run(wb, run_dirs, a.system, out_root, a.apply_accepted)
    except (InputError, grc.PathError) as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    print(f"Wrote {out}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
