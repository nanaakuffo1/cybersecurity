#!/usr/bin/env python3
"""Build the extended Control Readiness Crosswalk workbook from the CSV and YAML data.

Pack v1.0. Offline and read-only apart from the output file. It never touches a tenant.

What it does
  1. Opens the input workbook (the template, or a copy Nana has already filled in).
  2. Leaves every existing tab, formula, drop-down and named range as it is.
  3. Renames the GovRAMP tier tabs so the program is visible (Snapshot (40) becomes
     GovRAMP Snapshot (40), and so on) and updates the matching column headers.
  4. Adds or refreshes generated tabs: TX-RAMP L1, FedRAMP Rev5, CMMC 2.0, ISO 27001 Annex A,
     ISO 27001 Clauses, NIST CSF 2.0, NIST 800-171 r3, PCI DSS 4.0.1, CIS v8.1, HIPAA Security,
     GDPR, Assessments, Assessment Map, CCM Domains, Mapping Sources.
  5. Appends generated columns to the right of the Crosswalk tab, a derived readiness block
     under the Dashboard, notes under README and one Change Log row.

Manual columns on generated tabs (Assessed Status, Owner, Notes, SoA fields) are read from the
input first and written back by ID, so re-running on a filled-in workbook keeps that work.

Usage
  python3 scripts/build_crosswalk.py \
      --in workbook/Control_Readiness_Crosswalk_Template.xlsx \
      --out workbook/Control_Readiness_Crosswalk.xlsx
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import re
import sys
from copy import copy
from pathlib import Path

import openpyxl
import yaml
from openpyxl.styles import Alignment, Font, PatternFill
from openpyxl.utils import get_column_letter
from openpyxl.worksheet.datavalidation import DataValidation

ROOT = Path(__file__).resolve().parent.parent
DATA = ROOT / "data"
PACK = "Pack v1.0"

CR = "'Control Register'"
CR_IDS = f"{CR}!$A$5:$A$325"
CR_MET = {"A": f"{CR}!$U$5:$U$325", "B": f"{CR}!$X$5:$X$325"}

GENERATED_TABS = [
    "TX-RAMP L1", "FedRAMP Rev5", "CMMC 2.0", "GDPR", "ISO 27001 Annex A", "ISO 27001 Clauses", "NIST CSF 2.0", "NIST 800-171 r3", "PCI DSS 4.0.1",
    "CIS v8.1", "HIPAA Security", "CCM Domains", "Assessments", "Assessment Map", "Mapping Sources",
]
TIER_RENAMES = {  # template tab name -> name that shows the program (Nana, Dec 5 2026)
    "Snapshot (40)": "GovRAMP Snapshot (40)", "Core (60)": "GovRAMP Core (60)",
    "Ready (80)": "GovRAMP Ready (80)", "Authorized (319)": "GovRAMP Authorized (319)",
}
TIER_HEADER_CELLS = {"Control Register": ("F4", "G4", "H4", "I4"), "Crosswalk": ("E4", "F4", "G4", "H4")}
TAB_BEFORE = {"TX-RAMP L1": "TX-RAMP L2"}  # keep the two TX-RAMP levels side by side
MANUAL_HEADERS = ["Assessed Status", "Owner", "Notes", "Applicable (SoA)", "SoA Justification"]
NOTE_FILL = PatternFill("solid", fgColor="FFF2CC")
FORMULA_FILL = PatternFill("solid", fgColor="EDEDED")
WRAP = Alignment(wrap_text=True, vertical="top")
ISO_CLAUSE_FIXUPS = {"c6.11": "c6.1.1", "c6.13": "c6.1.3"}  # apparent typos in the NIST source, flagged in README


# ---------------------------------------------------------------------------------------- data


def read_csv(rel: str) -> list[dict]:
    with open(DATA / rel, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


def split_ids(s: str) -> list[str]:
    return [x.strip() for x in re.split(r"[;,]", s or "") if x.strip()]


def control_catalog() -> dict[str, dict]:
    return {r["id"]: r for r in read_csv("frameworks/nist-800-53r5-controls.csv")}


def expand_family(token: str, catalog: dict[str, dict]) -> list[str]:
    """A bare family token such as 'CP' means the whole family: expand to its base controls."""
    if re.fullmatch(r"[A-Z]{2}", token):
        return [cid for cid, r in catalog.items()
                if cid.startswith(token + "-") and "(" not in cid and not r["status"]]
    return [token]


def load_olir(catalog: dict[str, dict]) -> tuple[dict[str, dict[str, list[str]]], list[str]]:
    """csf_id -> {'53': [...], '171': [...], 'ISO': [...], 'PCI': [...], 'CIS': [...], 'CCM': [...]}"""
    out: dict[str, dict[str, list[str]]] = {}
    notes: list[str] = []
    path = DATA / "sources" / "olir-csf2-informative-references.tsv"
    lines = [ln.rstrip("\n") for ln in path.open(encoding="utf-8") if not ln.startswith("#")]
    for ln in lines[1:]:
        cells = ln.split("\t")
        csf_id, refs = cells[0], {}
        for c in cells[1:]:
            k, _, v = c.partition("=")
            refs[k] = [x for x in v.split(",") if x]
        nist = []
        for t in refs.get("53", []):
            exp = expand_family(t, catalog)
            if exp != [t]:
                notes.append(f"{csf_id}: SP 800-53 family reference '{t}' expanded to {len(exp)} base controls")
            nist.extend(exp)
        refs["53"] = nist
        iso, last_clause = [], False
        for t in refs.get("ISO", []):
            if not t.startswith(("A", "c")):
                t = ("c" if last_clause else "A") + t
            t = re.sub(r"\(.\)$", "", t)
            if t in ISO_CLAUSE_FIXUPS:
                notes.append(f"{csf_id}: ISO clause '{t}' read as '{ISO_CLAUSE_FIXUPS[t]}' (apparent source typo)")
                t = ISO_CLAUSE_FIXUPS[t]
            last_clause = t.startswith("c")
            iso.append(t)
        refs["ISO"] = iso
        out[csf_id] = refs
    return out, notes


def invert(olir: dict, key: str, match=lambda ref, req: ref == req) -> dict:
    """Return a function req -> (sorted 800-53 ids, sorted csf ids) joined through shared CSF rows."""
    def lookup(req: str) -> tuple[list[str], list[str]]:
        nist, csf = set(), set()
        for csf_id, refs in olir.items():
            if any(match(r, req) for r in refs.get(key, [])):
                csf.add(csf_id)
                nist.update(refs.get("53", []))
        return sort_ids(nist), sorted(csf)
    return lookup


def sort_key(cid: str):
    m = re.fullmatch(r"([A-Z]{2})-(\d+)(?:\((\d+)\))?", cid)
    return (m.group(1), int(m.group(2)), int(m.group(3) or 0)) if m else (cid, 0, 0)


def sort_ids(ids) -> list[str]:
    return sorted(set(ids), key=sort_key)


# ------------------------------------------------------------------------------------- writing


def header_styles(wb):
    ws = wb["Control Register"]
    return {"title": copy(ws["A1"].font), "head_font": copy(ws["A4"].font), "head_fill": copy(ws["A4"].fill),
            "head_align": copy(ws["A4"].alignment), "border": copy(ws["A4"].border)}


def harvest_manual(wb, name: str) -> dict[str, dict[str, object]]:
    if name not in wb.sheetnames:
        return {}
    ws = wb[name]
    heads = {ws.cell(4, c).value: c for c in range(1, ws.max_column + 1)}
    keep = {h: c for h, c in heads.items() if h in MANUAL_HEADERS}
    out = {}
    for r in range(5, ws.max_row + 1):
        rid = ws.cell(r, 1).value
        if rid is None:
            continue
        vals = {h: ws.cell(r, c).value for h, c in keep.items() if ws.cell(r, c).value not in (None, "")}
        if vals:
            out[str(rid)] = vals
    return out


def new_sheet(wb, name: str, title: str, note: str, styles, before: str = "Action Plan"):
    if name in wb.sheetnames:
        del wb[name]
    idx = wb.sheetnames.index(before) if before in wb.sheetnames else len(wb.sheetnames)
    ws = wb.create_sheet(name, idx)
    ws["A1"] = title
    ws["A1"].font = styles["title"]
    ws["A2"] = f"{note} Generated by scripts/build_crosswalk.py ({PACK}). Edit only the manual columns."
    ws["A2"].alignment = Alignment(wrap_text=False)
    return ws


def write_header(ws, headers: list[str], styles, row: int = 4, widths: dict | None = None):
    for i, h in enumerate(headers, 1):
        c = ws.cell(row, i, h)
        c.font, c.fill, c.alignment, c.border = (copy(styles["head_font"]), copy(styles["head_fill"]),
                                                 copy(styles["head_align"]), copy(styles["border"]))
        ws.column_dimensions[get_column_letter(i)].width = (widths or {}).get(h, 14)
    ws.freeze_panes = ws.cell(row + 1, 2)


def readiness_formulas(r: int, map_col: str, helper_col: str) -> dict[str, str]:
    """Formulas for one requirement row. map_col holds '; '-separated NIST IDs, helper_col the ;ID; string."""
    hit = f"ISNUMBER(SEARCH(\";\"&{CR_IDS}&\";\",${helper_col}{r}))"
    f = {"helper": f'=";"&SUBSTITUTE(SUBSTITUTE({map_col}{r}," ",""),CHAR(10),"")&";"',
         "in_reg": f'=IF(TRIM({map_col}{r})="",0,SUMPRODUCT(--{hit}))'}
    for s in ("A", "B"):
        f[f"met_{s}"] = f'=IF(TRIM({map_col}{r})="",0,SUMPRODUCT({hit}*({CR_MET[s]}="Met")))'
        f[f"na_{s}"] = f'=IF(TRIM({map_col}{r})="",0,SUMPRODUCT({hit}*({CR_MET[s]}="Not Assessed")))'
    return f


def write_framework_tab(wb, styles, name: str, title: str, note: str, rows: list[dict],
                        extra_cols: list[str], widths: dict | None = None, soa: bool = False) -> int:
    """rows: dicts with id, group, title, extras (list), nist (list), basis, related (str)."""
    manual = harvest_manual(wb, name)
    ws = new_sheet(wb, name, title, note, styles, before=TAB_BEFORE.get(name, "Action Plan"))
    heads = (["ID", "Group", "Title (short)"] + extra_cols +
             ["Mapped NIST 800-53 (drives readiness)", "Basis", "Related via CSF 2.0 (derived, not counted)",
              "# Mapped", "# In Register", "Met (A)", "% Met (A)", "Derived Status (A)",
              "Met (B)", "% Met (B)", "Derived Status (B)", "Assessed Status", "Owner", "Notes"])
    if soa:
        heads += ["Applicable (SoA)", "SoA Justification"]
    heads += ["_map_helper", "_na_A", "_na_B"]
    base_w = {"Title (short)": 42, "Mapped NIST 800-53 (drives readiness)": 40,
              "Related via CSF 2.0 (derived, not counted)": 40, "Derived Status (A)": 22,
              "Derived Status (B)": 22, "Notes": 30, "SoA Justification": 30, "Basis": 22}
    base_w.update(widths or {})
    write_header(ws, heads, styles, widths=base_w)
    col = {h: get_column_letter(i) for i, h in enumerate(heads, 1)}
    mp, hp = col["Mapped NIST 800-53 (drives readiness)"], col["_map_helper"]
    last = 4 + len(rows)
    for i, row in enumerate(rows):
        r = 5 + i
        vals = [row["id"], row.get("group", ""), row["title"], *row.get("extras", []),
                "; ".join(row["nist"]), row["basis"], row.get("related", "")]
        for j, v in enumerate(vals, 1):
            ws.cell(r, j, v).alignment = WRAP
        f = readiness_formulas(r, mp, hp)
        put = {"# Mapped": f'=IF(TRIM({mp}{r})="",0,LEN({hp}{r})-LEN(SUBSTITUTE({hp}{r},";",""))-1)',
               "# In Register": f["in_reg"], "_map_helper": f["helper"], "_na_A": f["na_A"], "_na_B": f["na_B"]}
        for s in ("A", "B"):
            n, met, pct, na = col["# In Register"], col[f"Met ({s})"], col[f"% Met ({s})"], col[f"_na_{s}"]
            put[f"Met ({s})"] = f[f"met_{s}"]
            put[f"% Met ({s})"] = f"=IF({n}{r}=0,\"\",{met}{r}/{n}{r})"
            put[f"Derived Status ({s})"] = (
                f'=IF({n}{r}=0,"No mapped control in register",IF({met}{r}={n}{r},"Met (derived)",'
                f'IF({met}{r}>0,"Partial (derived)",IF({na}{r}={n}{r},"Not Assessed","Gap (derived)"))))')
        for h, v in put.items():
            c = ws.cell(r, heads.index(h) + 1, v)
            c.fill = FORMULA_FILL
            if h.startswith("% Met"):
                c.number_format = "0%"
        for h, v in manual.get(str(row["id"]), {}).items():
            if h in heads:
                ws.cell(r, heads.index(h) + 1, v)
    for h in ("_map_helper", "_na_A", "_na_B"):
        ws.column_dimensions[col[h]].hidden = True
    dv = DataValidation(type="list", formula1="=ImplStatus", allow_blank=True)
    dv.add(f"{col['Assessed Status']}5:{col['Assessed Status']}{last}")
    ws.add_data_validation(dv)
    if soa:
        dv2 = DataValidation(type="list", formula1="=YesNo", allow_blank=True)
        dv2.add(f"{col['Applicable (SoA)']}5:{col['Applicable (SoA)']}{last}")
        ws.add_data_validation(dv2)
    ws.auto_filter.ref = f"A4:{col['Notes']}{last}"
    return last


# ---------------------------------------------------------------------------------- frameworks


def build_rows(catalog, olir):
    reg = {}
    iso_lookup = invert(olir, "ISO")
    primary = {r["iso_id"]: r for r in read_csv("mappings/iso27001-annex-a-to-nist-800-53r5-primary.csv")}
    rows_iso = []
    for r in read_csv("frameworks/iso27001-2022-annex-a.csv"):
        derived, csf = iso_lookup(r["id"])
        prim = split_ids(primary.get(r["id"], {}).get("nist_800_53", ""))
        overlap = set(prim) & set(derived)
        basis = "inferred, corroborated by OLIR" if overlap else "inferred"
        rows_iso.append({"id": r["id"], "group": r["theme"], "title": r["short_title"],
                         "extras": ["; ".join(csf)], "nist": prim or derived,
                         "basis": basis if prim else "derived (CSF 2.0 join)",
                         "related": "; ".join(c for c in derived if c not in prim)})
    reg["ISO 27001 Annex A"] = rows_iso

    rows_cl = []
    for r in read_csv("frameworks/iso27001-2022-clauses.csv"):
        derived, csf = iso_lookup(r["id"])
        if not csf:  # c6.1.x rows also pick up the parent c6.1 references
            derived, csf = invert(olir, "ISO", lambda ref, req: req.startswith(ref + "."))(r["id"])
        rows_cl.append({"id": r["id"], "group": r["clause"], "title": r["short_title"], "extras": ["; ".join(csf)],
                        "nist": derived, "basis": "derived (CSF 2.0 join)" if derived else "no published mapping",
                        "related": ""})
    reg["ISO 27001 Clauses"] = rows_cl

    rows_csf = []
    for r in read_csv("frameworks/nist-csf-2.0.csv"):
        refs = olir.get(r["id"], {})
        rows_csf.append({"id": r["id"], "group": f"{r['function']} / {r['category']}", "title": r["text"],
                         "extras": [r["category_id"]], "nist": sort_ids(refs.get("53", [])),
                         "basis": "authoritative (NIST OLIR)" if refs.get("53") else "no 800-53 reference published",
                         "related": ""})
    reg["NIST CSF 2.0"] = rows_csf

    rows_171 = []
    for r in read_csv("frameworks/nist-sp800-171r3.csv"):
        if r["status"]:
            continue
        rows_171.append({"id": r["id"], "group": r["family"], "title": r["title"], "extras": [],
                         "nist": split_ids(r["source_800_53"]), "basis": "authoritative (SP 800-171r3 source controls)",
                         "related": ""})
    reg["NIST 800-171 r3"] = rows_171

    pci_sub = sorted({x for refs in olir.values() for x in refs.get("PCI", [])},
                     key=lambda s: [int(p) for p in s.split(".")])
    rows_pci = []
    for r in read_csv("frameworks/pci-dss-4.0.1.csv"):
        subs = [s for s in pci_sub if s.split(".")[0] == r["id"]]
        nist, csf = invert(olir, "PCI", lambda ref, req: ref.split(".")[0] == req)(r["id"])
        rows_pci.append({"id": r["id"], "group": r["goal"], "title": r["short_title"],
                         "extras": ["; ".join(subs), "; ".join(csf)], "nist": nist,
                         "basis": "derived (CSF 2.0 join)", "related": ""})
    reg["PCI DSS 4.0.1"] = rows_pci

    cis_sg = sorted({x for refs in olir.values() for x in refs.get("CIS", [])},
                    key=lambda s: [int(p) for p in s.split(".")])
    rows_cis = []
    for r in read_csv("frameworks/cis-controls-v8.1.csv"):
        sgs = [s for s in cis_sg if s.split(".")[0] == r["id"]]
        nist, csf = invert(olir, "CIS", lambda ref, req: ref.split(".")[0] == req)(r["id"])
        rows_cis.append({"id": r["id"], "group": "", "title": r["short_title"],
                         "extras": ["; ".join(sgs), "; ".join(csf)], "nist": nist,
                         "basis": "derived (CSF 2.0 join)" if nist else "no safeguard in NIST OLIR set",
                         "related": ""})
    reg["CIS v8.1"] = rows_cis

    hip = {r["hipaa_id"]: r for r in read_csv("mappings/hipaa-to-nist-800-53r5.csv")}
    rows_h = []
    for r in read_csv("frameworks/hipaa-security-rule.csv"):
        m = hip.get(r["id"], {})
        rows_h.append({"id": r["id"], "group": f"{r['safeguard']} / {r['level']}", "title": r["title"],
                       "extras": [], "nist": split_ids(m.get("nist_800_53", "")),
                       "basis": m.get("basis", "unmapped"), "related": m.get("note", "")})
    reg["HIPAA Security"] = rows_h

    tx = read_csv("frameworks/txramp-2.0-baselines.csv")
    reg["TX-RAMP L1"] = [{"id": r["id"], "group": catalog[r["id"]]["family"], "title": catalog[r["id"]]["title"],
                          "extras": [r["level2"] or "No"], "nist": [r["id"]],
                          "basis": "authoritative (TX-RAMP 2.0 baseline)", "related": ""}
                         for r in tx if r["level1"]]

    reg["FedRAMP Rev5"] = [{"id": r["id"], "group": catalog[r["id"]]["family"], "title": catalog[r["id"]]["title"],
                            "extras": [r["li_saas"], r["low"], r["moderate"], r["high"]], "nist": [r["id"]],
                            "basis": "authoritative (FedRAMP Rev5 baseline)", "related": ""}
                           for r in read_csv("frameworks/fedramp-rev5-baselines.csv")]

    r3 = {r["id"]: r for r in read_csv("frameworks/nist-sp800-171r3.csv")}
    rows_cm = []
    for r in read_csv("frameworks/cmmc-2.0.csv"):
        succ = split_ids(r["r3_successor"])
        via = [s for s in succ if not r3[s]["status"]]
        if r["level3"]:
            nist, basis = split_ids(r["nist_override"]), "authoritative (SP 800-172 to 800-53, NIST CPRT)"
        elif r["nist_override"]:
            nist, basis = split_ids(r["nist_override"]), "inferred (r3 item withdrawn with no successor)"
        else:
            nist = sort_ids(c for s in via for c in split_ids(r3[s]["source_800_53"]))
            same = succ == [f"03.{int(r['id'].split('.')[1]):02d}.{int(r['id'].split('.')[2]):02d}"]
            basis = ("derived (800-171 r3 same number)" if same else "derived (r3 successor, broader than r2)")
        rows_cm.append({"id": r["id"], "group": r["family"], "title": r["title"],
                        "extras": [r["practice_id"], r["level1_far"], r["level1"], r["level2"], r["level3"],
                                   "; ".join(via)], "nist": nist, "basis": basis, "related": r["title_source"]})
    reg["CMMC 2.0"] = rows_cm

    gd = {r["gdpr_id"]: r for r in read_csv("mappings/gdpr-to-nist-800-53r5.csv")}
    reg["GDPR"] = [{"id": r["id"], "group": r["chapter"], "title": r["title"], "extras": [],
                    "nist": split_ids(gd.get(r["id"], {}).get("nist_800_53", "")),
                    "basis": gd.get(r["id"], {}).get("basis", "unmapped"), "related": gd.get(r["id"], {}).get("note", "")}
                   for r in read_csv("frameworks/gdpr.csv")]
    return reg


FRAMEWORK_META = {
    "TX-RAMP L1": ("TX-RAMP Level 1: 117 controls (TX-RAMP 2.0 Control Baselines, Texas DIR, Nov 2022)",
                   "Each control maps to itself in the Control Register (authoritative). TX-RAMP L2 is the template's own tab. Verify against the current Texas DIR baseline: Program Manual 4.0 (Feb 2026) may have changed it.",
                   ["Also in TX-RAMP L2"], False),
    "FedRAMP Rev5": ("FedRAMP Rev5 baselines: LI-SaaS, Low (156), Moderate (323), High (410)",
                     "One row per control with a column per level; the Dashboard counts each level. LI-SaaS shows the FedRAMP tailoring action. Source is FedRAMP's LEGACY baseline workbook: FedRAMP is replacing it with the 2026 Consolidated Rules, so verify before use. Controls not in the GovRAMP register show No mapped control.",
                     ["LI-SaaS (tailoring)", "Low", "Moderate", "High"], False),
    "CMMC 2.0": ("CMMC 2.0: Level 1 (FAR 52.204-21), Level 2 (SP 800-171 r2, 110), Level 3 (24 SP 800-172 requirements)",
                 "L2 links come from the 800-171 r3 requirement with the same number, or its r3 successor when r3 withdrew it (derived). L3 links are NIST's own (authoritative). Level 1 is 17 practices in the CMMC 2.0 model and 15 FAR requirements in 32 CFR 170; verify the L1 and L3 lists against 32 CFR 170.",
                 ["Practice ID", "L1 FAR ref", "Level 1", "Level 2", "Level 3", "Via 800-171 r3"], False),
    "GDPR": ("EU GDPR (Regulation 2016/679): security and accountability articles",
             "Article numbers and short titles; the regulation is free on EUR-Lex. 800-53 links are INFERRED. Most privacy articles map to the PT family, which GovRAMP Moderate does not include, so they show No mapped control in register.",
             [], False),
    "ISO 27001 Annex A": ("ISO/IEC 27001:2022 Annex A (93 controls) and Statement of Applicability",
                          "IDs and paraphrased titles only (ISO text is copyrighted). Primary 800-53 links are analyst-inferred and checked against NIST OLIR; the derived column shows every link implied by the CSF 2.0 join.",
                          ["CSF 2.0 Subcategories (OLIR)"], True),
    "ISO 27001 Clauses": ("ISO/IEC 27001:2022 clauses 4 to 10 (ISMS requirements)",
                          "Certification needs these management-system clauses as well as Annex A. 800-53 links are derived through CSF 2.0 and are indicative only.",
                          ["CSF 2.0 Subcategories (OLIR)"], False),
    "NIST CSF 2.0": ("NIST Cybersecurity Framework 2.0 subcategories",
                     "800-53 links are NIST's own informative references (authoritative).", ["Category"], False),
    "NIST 800-171 r3": ("NIST SP 800-171 Rev 3 requirements (97 active)",
                        "800-53 links are the source controls NIST lists for each requirement (authoritative). CMMC Level 2 still assesses Rev 2 (110 requirements); Rev 2 is not loaded yet.",
                        [], False),
    "PCI DSS 4.0.1": ("PCI DSS v4.0.1 principal requirements",
                      "Requirement numbers and paraphrased headings only. 800-53 links are derived by joining PCI SSC's and NIST's CSF 2.0 references.",
                      ["Sub-requirements in OLIR", "CSF 2.0 Subcategories (OLIR)"], False),
    "CIS v8.1": ("CIS Critical Security Controls v8.1",
                 "Control numbers and paraphrased names only. 800-53 links are derived by joining CIS's and NIST's CSF 2.0 references.",
                 ["Safeguards in OLIR", "CSF 2.0 Subcategories (OLIR)"], False),
    "HIPAA Security": ("HIPAA Security Rule standards and implementation specifications (45 CFR 164 Subpart C)",
                       "Titles from NIST SP 800-66r2 (CPRT). 800-53 links are INFERRED; validate against SP 800-66r2 before relying on them.",
                       [], False),
}


# ------------------------------------------------------------------------------- other tabs


def rename_tier_tabs(wb):
    """Show the program in the GovRAMP tier tab names. Idempotent; no formula refers to these tab names."""
    for old, new in TIER_RENAMES.items():
        if old in wb.sheetnames and new not in wb.sheetnames:
            wb[old].title = new
    for tab, cells in TIER_HEADER_CELLS.items():
        for ref in cells:
            if wb[tab][ref].value in TIER_RENAMES:
                wb[tab][ref].value = TIER_RENAMES[wb[tab][ref].value]


def write_ccm(wb, styles, olir):
    ws = new_sheet(wb, "CCM Domains", "CSA Cloud Controls Matrix v4.0 domains (CAIQ v4)",
                   "Domain rollup of CSA's own CSF 2.0 informative reference. Control IDs only.", styles)
    names = {"A&A": "Audit and Assurance", "AIS": "Application and Interface Security",
             "BCR": "Business Continuity and Operational Resilience", "CCC": "Change Control and Configuration",
             "CEK": "Cryptography, Encryption and Key Management", "DCS": "Datacenter Security",
             "DSP": "Data Security and Privacy", "GRC": "Governance, Risk and Compliance", "HRS": "Human Resources",
             "IAM": "Identity and Access Management", "IPY": "Interoperability and Portability",
             "IVS": "Infrastructure and Virtualization Security", "LOG": "Logging and Monitoring",
             "SEF": "Security Incident Management and Forensics", "STA": "Supply Chain Transparency and Accountability",
             "TVM": "Threat and Vulnerability Management", "UEM": "Universal Endpoint Management"}
    heads = ["Domain", "Name (short)", "CCM controls in OLIR", "CSF 2.0 Categories", "NIST 800-53 (derived)",
             "ISO 27001 Annex A (derived)", "Basis"]
    write_header(ws, heads, styles, widths={"Name (short)": 34, "CCM controls in OLIR": 40, "CSF 2.0 Categories": 30,
                                            "NIST 800-53 (derived)": 50, "ISO 27001 Annex A (derived)": 40, "Basis": 30})
    for i, (dom, nm) in enumerate(names.items()):
        ctrls, cats, nist, iso = set(), set(), set(), set()
        for csf_id, refs in olir.items():
            hits = [c for c in refs.get("CCM", []) if c.split("-")[0] == dom]
            if hits:
                ctrls.update(hits)
                cats.add(csf_id.split("-")[0])
                nist.update(refs.get("53", []))
                iso.update(x for x in refs.get("ISO", []) if x.startswith("A"))
        vals = [dom, nm, "; ".join(sorted(ctrls)), "; ".join(sorted(cats)), "; ".join(sort_ids(nist)),
                "; ".join(sorted(iso, key=lambda s: [int(p) for p in s[1:].split(".")])),
                "authoritative control links (CSA, NIST OLIR); domain rollup derived"]
        for j, v in enumerate(vals, 1):
            ws.cell(5 + i, j, v).alignment = WRAP


def write_assessments(wb, styles):
    data = yaml.safe_load((DATA / "assessments" / "assessments.yaml").read_text(encoding="utf-8"))["assessments"]
    ws = new_sheet(wb, "Assessments", "Security questionnaires and assessment programs",
                   "Program facts are from public pages and are marked Verify until checked. No questionnaire text is reproduced.",
                   styles)
    heads = ["ID", "Name", "Publisher", "Version tracked", "Access / license", "Typical use", "Structure",
             "How it maps here", "Verify?"]
    write_header(ws, heads, styles, widths={h: 30 for h in heads} | {"ID": 10, "Verify?": 9})
    for i, a in enumerate(data):
        vals = [a["id"], a["name"], a["publisher"], a["version_tracked"], a["access"], a["used_for"], a["structure"],
                a["mapping_basis"], "Yes" if a.get("verify") else "No"]
        for j, v in enumerate(vals, 1):
            ws.cell(5 + i, j, v).alignment = WRAP


def write_topic_map(wb, styles, olir):
    rows = read_csv("assessments/topic-hub.csv")
    ws = new_sheet(wb, "Assessment Map", "Assessment and framework topic map",
                   "One row per security topic. Read across to see where the same evidence answers SIG, CAIQ, HECVAT, SOC 2, ISO, PCI, CIS and HIPAA. Topic links are analyst-inferred; the OLIR check column shows how many listed ISO and CCM links NIST's CSF 2.0 references confirm.",
                   styles)
    heads = ["Topic", "CSF 2.0 Categories", "NIST 800-53 Families", "ISO 27001 Annex A", "CSA CCM / CAIQ Domains",
             "SIG Domains (verify)", "HECVAT Sections (verify)", "PCI DSS Reqs", "CIS v8.1 Controls", "HIPAA",
             "SOC 2 TSC", "OLIR check (ISO, CCM confirmed / listed)", "Basis"]
    write_header(ws, heads, styles, widths={h: 26 for h in heads} | {"Topic": 30})
    keys = ["topic", "csf_categories", "nist_800_53_families", "iso_annex_a", "ccm_domains", "sig_domains",
            "hecvat_sections", "pci_requirements", "cis_controls", "hipaa", "soc2_tsc"]
    for i, r in enumerate(rows):
        cats = split_ids(r["csf_categories"])
        linked_iso, linked_ccm = set(), set()
        for csf_id, refs in olir.items():
            if any(csf_id == c or csf_id.startswith(c + "-") for c in cats):
                linked_iso.update(refs.get("ISO", []))
                linked_ccm.update(x.split("-")[0] for x in refs.get("CCM", []))
        iso, ccm = split_ids(r["iso_annex_a"]), split_ids(r["ccm_domains"])
        ok = sum(1 for x in iso if x in linked_iso) + sum(1 for x in ccm if x in linked_ccm)
        vals = [r[k].replace(";", "; ") for k in keys] + [f"{ok} / {len(iso) + len(ccm)}", "inferred (analyst)"]
        for j, v in enumerate(vals, 1):
            ws.cell(5 + i, j, v).alignment = WRAP


def write_sources(wb, styles, notes: list[str]):
    data = yaml.safe_load((DATA / "sources" / "sources.yaml").read_text(encoding="utf-8"))["sources"]
    ws = new_sheet(wb, "Mapping Sources", "Mapping sources and basis legend",
                   "authoritative = published by the owner or NIST. derived = joined through a shared CSF 2.0 subcategory. inferred = analyst judgement, validate before use.",
                   styles, before="Change Log")
    heads = ["Source ID", "Title", "Publisher", "URL", "Retrieved", "Used for", "License / limits", "Caveat"]
    write_header(ws, heads, styles, widths={h: 34 for h in heads} | {"Source ID": 16, "Retrieved": 12})
    r = 5
    for s in data:
        vals = [s["id"], s["title"], s.get("publisher", ""), s.get("url", ""), str(s.get("retrieved", "")),
                s.get("used_for", ""), s.get("license", ""), s.get("caveat", "")]
        for j, v in enumerate(vals, 1):
            ws.cell(r, j, v).alignment = WRAP
        r += 1
    r += 1
    ws.cell(r, 1, "Normalization notes from this build").font = Font(bold=True)
    for n in notes:
        r += 1
        ws.cell(r, 1, n)


def extend_crosswalk(wb, styles, reg, olir):
    ws = wb["Crosswalk"]
    cr = wb["Control Register"]
    base = {r["id"]: r for r in read_csv("frameworks/nist-800-53r5-baselines.csv")}
    csf_by = {}
    for csf_id, refs in olir.items():
        if "-" in csf_id:
            for c in refs.get("53", []):
                csf_by.setdefault(c, set()).add(csf_id)

    def rev(tab):
        out = {}
        for row in reg[tab]:
            for c in row["nist"]:
                out.setdefault(c, []).append(row["id"])
        return out

    iso, s171, pci, cis, hip = (rev("ISO 27001 Annex A"), rev("NIST 800-171 r3"), rev("PCI DSS 4.0.1"),
                                rev("CIS v8.1"), rev("HIPAA Security"))
    cmmc, gdpr = rev("CMMC 2.0"), rev("GDPR")
    tx1 = {r["id"] for r in reg["TX-RAMP L1"]}
    fed = {r["id"]: r["extras"] for r in reg["FedRAMP Rev5"]}
    heads = ["800-53B Low", "800-53B Moderate", "800-53B High", "CSF 2.0 (authoritative)",
             "ISO 27001 Annex A (inferred primary)", "800-171 r3 (authoritative)", "PCI DSS (derived)",
             "CIS v8.1 (derived)", "HIPAA (inferred)", "TX-RAMP L1", "FedRAMP LI-SaaS (tailoring)", "FedRAMP Low",
             "FedRAMP Moderate", "FedRAMP High", "CMMC 2.0 (L2 derived, L3 authoritative)", "GDPR (inferred)"]
    start = 15  # column O, right after the template's last Crosswalk column (N)
    ws.cell(3, start, f"Generated columns ({PACK}): see Mapping Sources for basis").font = Font(italic=True)
    for i, h in enumerate(heads):
        c = ws.cell(4, start + i, h)
        src = ws.cell(4, 14)
        c.font, c.fill, c.alignment, c.border = copy(src.font), copy(src.fill), copy(src.alignment), copy(src.border)
        ws.column_dimensions[get_column_letter(start + i)].width = 18
    for r in range(5, 326):
        cid = cr.cell(r, 1).value
        b = base.get(cid, {})
        vals = [b.get("low", ""), b.get("moderate", ""), b.get("high", ""),
                "; ".join(sorted(csf_by.get(cid, []))), "; ".join(iso.get(cid, [])), "; ".join(s171.get(cid, [])),
                "; ".join(pci.get(cid, [])), "; ".join(cis.get(cid, [])), "; ".join(hip.get(cid, [])),
                "Yes" if cid in tx1 else "", *fed.get(cid, ["", "", "", ""]),
                "; ".join(cmmc.get(cid, [])), "; ".join(gdpr.get(cid, []))]
        for i, v in enumerate(vals):
            ws.cell(r, start + i, v or None)
    ws.auto_filter.ref = f"A4:{get_column_letter(start + len(heads) - 1)}325"


# Dashboard rows: (label, tab, column whose non-blank cells select the rows, or None for every row)
DASHBOARD_ROWS = [
    ("TX-RAMP L1", "TX-RAMP L1", None),
    ("FedRAMP LI-SaaS", "FedRAMP Rev5", "LI-SaaS (tailoring)"),
    ("FedRAMP Low", "FedRAMP Rev5", "Low"),
    ("FedRAMP Moderate", "FedRAMP Rev5", "Moderate"),
    ("FedRAMP High", "FedRAMP Rev5", "High"),
    ("CMMC Level 1", "CMMC 2.0", "Level 1"),
    ("CMMC Level 2", "CMMC 2.0", "Level 2"),
    ("CMMC Level 3 (800-172 only)", "CMMC 2.0", "Level 3"),
    ("ISO 27001 Annex A", "ISO 27001 Annex A", None),
    ("ISO 27001 Clauses", "ISO 27001 Clauses", None),
    ("NIST CSF 2.0", "NIST CSF 2.0", None),
    ("NIST 800-171 r3", "NIST 800-171 r3", None),
    ("PCI DSS 4.0.1", "PCI DSS 4.0.1", None),
    ("CIS v8.1", "CIS v8.1", None),
    ("HIPAA Security", "HIPAA Security", None),
    ("GDPR", "GDPR", None),
]


def extend_dashboard(wb, styles, lasts: dict[str, int]):
    ws = wb["Dashboard"]
    top = 39
    for r in range(top, top + 60):
        for c in range(1, 10):
            ws.cell(r, c).value = None
    ws.cell(top - 1, 1, f"Derived framework readiness ({PACK}, generated)").font = copy(ws["A4"].font)
    ws.cell(top, 1, "Counts requirements whose mapped 800-53 controls are Met in the Control Register. Indicative only: "
                    "a framework is met when its own requirements are assessed, not by inference.")
    r = top + 1
    for sys_ in ("A", "B"):
        ws.cell(r, 1, f"System {sys_}").font = copy(ws["A4"].font)
        r += 1
        heads = ["Framework", "Requirements", "Met (derived)", "Partial", "Gap", "Not Assessed",
                 "No mapped control", "", "% Met"]
        for i, h in enumerate(heads, 1):
            src = ws.cell(5, i)
            c = ws.cell(r, i, h or None)
            c.font, c.fill, c.alignment, c.border = copy(src.font), copy(src.fill), copy(src.alignment), copy(src.border)
        r += 1
        for label_, tab, filt in DASHBOARD_ROWS:
            last = lasts[tab]
            hdr = [wb[tab].cell(4, c).value for c in range(1, wb[tab].max_column + 1)]
            col = get_column_letter(hdr.index(f"Derived Status ({sys_})") + 1)
            rng = f"'{tab}'!${col}$5:${col}${last}"
            sel = ""
            if filt:
                fc = get_column_letter(hdr.index(filt) + 1)
                sel = f",'{tab}'!${fc}$5:${fc}${last},\"<>\""
            ws.cell(r, 1, label_)
            ws.cell(r, 2, f"=COUNTIFS('{tab}'!$A$5:$A${last},\"<>\"{sel})")
            for i, label in enumerate(["Met (derived)", "Partial (derived)", "Gap (derived)", "Not Assessed",
                                       "No mapped control in register"], 3):
                ws.cell(r, i, f'=COUNTIFS({rng},"{label}"{sel})')
            ws.cell(r, 9, f"=IF(B{r}=0,0,C{r}/B{r})").number_format = "0%"
            r += 1
        r += 1


def append_readme(wb):
    ws = wb["README"]
    lines = [
        "", f"Framework extension ({PACK}, generated by compliance-automation/control-crosswalk)",
        "GovRAMP tier tabs are renamed to show the program: GovRAMP Snapshot (40), GovRAMP Core (60), GovRAMP Ready (80), "
        "GovRAMP Authorized (319). Their content and formulas are unchanged.",
        "New tabs: TX-RAMP L1, FedRAMP Rev5 (LI-SaaS, Low, Moderate, High), CMMC 2.0 (Levels 1 to 3), GDPR, "
        "ISO 27001 Annex A (with SoA columns), ISO 27001 Clauses, NIST CSF 2.0, NIST 800-171 r3, PCI DSS 4.0.1, "
        "CIS v8.1, HIPAA Security, CCM Domains, Assessments, Assessment Map, Mapping Sources.",
        "Each framework row lists mapped NIST 800-53 controls. Met (A/B) counts how many of those are Met in the Control "
        "Register, so readiness flows from the single source of truth. Derived status is an indicator, not an audit result.",
        "Basis column: authoritative (published by NIST or the owner), derived (joined through a shared CSF 2.0 subcategory), "
        "inferred (analyst judgement, validate first).",
        "Crosswalk tab: columns O onward add 800-53B baselines and the framework IDs that map to each NIST control.",
        "Dashboard: rows 38 onward hold derived readiness per framework for System A and System B.",
        "Do not edit generated tabs except the manual columns (Assessed Status, Owner, Notes, SoA). Re-run the generator to refresh.",
    ]
    start = 38
    for i, t in enumerate(lines):
        ws.cell(start + i, 1, t or None)
    ws.cell(start + 1, 1).font = copy(ws["A4"].font)


def append_changelog(wb, today: str):
    ws = wb["Change Log"]
    r = 4
    while ws.cell(r, 1).value not in (None, ""):
        if ws.cell(r, 2).value == "build_crosswalk.py" and ws.cell(r, 1).value == today:
            return
        r += 1
    vals = [today, "build_crosswalk.py", ", ".join(GENERATED_TABS[:11]) + ", tier tab names, Crosswalk, Dashboard",
            "", "Added or refreshed generated framework, assessment and source tabs", f"Generated ({PACK}); review with Nana"]
    for j, v in enumerate(vals, 1):
        ws.cell(r, j, v)


# ------------------------------------------------------------------------------------- main


def build(src: Path, dst: Path, today: str | None = None) -> dict:
    wb = openpyxl.load_workbook(src)
    for need in ("Control Register", "Crosswalk", "Dashboard", "README", "Change Log", "Lists"):
        if need not in wb.sheetnames:
            raise SystemExit(f"input workbook is missing the '{need}' tab; is this the crosswalk template?")
    rename_tier_tabs(wb)
    styles = header_styles(wb)
    catalog = control_catalog()
    olir, notes = load_olir(catalog)
    reg = build_rows(catalog, olir)
    lasts = {}
    for tab, (title, note, extras, soa) in FRAMEWORK_META.items():
        lasts[tab] = write_framework_tab(wb, styles, tab, title, note, reg[tab], extras, soa=soa)
    write_ccm(wb, styles, olir)
    write_assessments(wb, styles)
    write_topic_map(wb, styles, olir)
    write_sources(wb, styles, notes)
    extend_crosswalk(wb, styles, reg, olir)
    extend_dashboard(wb, styles, lasts)
    append_readme(wb)
    append_changelog(wb, today or dt.date.today().isoformat())
    dst.parent.mkdir(parents=True, exist_ok=True)
    wb.save(dst)
    return {"tabs": {t: len(reg[t]) for t in reg}, "notes": notes}


def main(argv=None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--in", dest="src", type=Path, required=True)
    ap.add_argument("--out", dest="dst", type=Path, required=True)
    ap.add_argument("--date", help="Change Log date (YYYY-MM-DD); defaults to today")
    a = ap.parse_args(argv)
    if a.src.resolve() == a.dst.resolve():
        raise SystemExit("--out must differ from --in; keep the input as a backup")
    res = build(a.src, a.dst, a.date)
    for t, n in res["tabs"].items():
        print(f"{t}: {n} rows")
    print(f"{len(res['notes'])} normalization notes (see Mapping Sources tab)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
