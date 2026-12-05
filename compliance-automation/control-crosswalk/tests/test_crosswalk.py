"""Tests for the control crosswalk data and generator. Pack v1.0. Synthetic statuses only."""
from __future__ import annotations

import csv
import shutil
import subprocess
import sys
from pathlib import Path

import openpyxl
import pytest
import yaml

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import build_crosswalk as bc  # noqa: E402

TEMPLATE = ROOT / "workbook" / "Control_Readiness_Crosswalk_Template.xlsx"
GENERATED = ROOT / "workbook" / "Control_Readiness_Crosswalk.xlsx"


def rows(rel):
    with open(ROOT / "data" / rel, newline="", encoding="utf-8") as f:
        return list(csv.DictReader(f))


@pytest.fixture(scope="module")
def catalog():
    return bc.control_catalog()


@pytest.fixture(scope="module")
def built(tmp_path_factory):
    out = tmp_path_factory.mktemp("cw") / "out.xlsx"
    bc.build(TEMPLATE, out, "2026-12-05")
    return out


# ------------------------------------------------------------------------------------- data


def test_every_mapped_800_53_id_exists(catalog):
    olir, _ = bc.load_olir(catalog)
    used = {c for refs in olir.values() for c in refs["53"]}
    for f in ("mappings/iso27001-annex-a-to-nist-800-53r5-primary.csv", "mappings/hipaa-to-nist-800-53r5.csv"):
        used |= {c for r in rows(f) for c in bc.split_ids(r["nist_800_53"])}
    used |= {c for r in rows("frameworks/nist-sp800-171r3.csv") for c in bc.split_ids(r["source_800_53"])}
    used |= {c for r in rows("mappings/gdpr-to-nist-800-53r5.csv") for c in bc.split_ids(r["nist_800_53"])}
    used |= {c for r in rows("frameworks/cmmc-2.0.csv") for c in bc.split_ids(r["nist_override"])}
    used |= {r["id"] for r in rows("frameworks/fedramp-rev5-baselines.csv")}
    used |= {r["id"] for r in rows("frameworks/txramp-2.0-baselines.csv")}
    missing = sorted(c for c in used if c not in catalog)
    assert not missing, f"unknown 800-53 ids: {missing}"


def test_iso_annex_a_is_complete_and_mapped():
    ann = [r["id"] for r in rows("frameworks/iso27001-2022-annex-a.csv")]
    assert len(ann) == 93 and len(set(ann)) == 93
    themes = [r["theme"] for r in rows("frameworks/iso27001-2022-annex-a.csv")]
    assert (themes.count("Organizational"), themes.count("People"), themes.count("Physical"),
            themes.count("Technological")) == (37, 8, 14, 34)
    prim = {r["iso_id"] for r in rows("mappings/iso27001-annex-a-to-nist-800-53r5-primary.csv")}
    assert prim == set(ann)


def test_hipaa_rows_all_have_a_mapping_marked_inferred():
    ids = {r["id"] for r in rows("frameworks/hipaa-security-rule.csv")}
    m = rows("mappings/hipaa-to-nist-800-53r5.csv")
    assert {r["hipaa_id"] for r in m} == ids
    assert {r["basis"] for r in m} == {"inferred"}


def test_171r3_has_97_active_requirements_with_sources():
    active = [r for r in rows("frameworks/nist-sp800-171r3.csv") if not r["status"]]
    assert len(active) == 97
    assert all(r["source_800_53"] for r in active)


def test_txramp_levels():
    tx = rows("frameworks/txramp-2.0-baselines.csv")
    l1 = {r["id"] for r in tx if r["level1"]}
    l2 = {r["id"] for r in tx if r["level2"]}
    assert (len(l1), len(l2)) == (117, 223)
    assert l1 <= l2
    wb = openpyxl.load_workbook(TEMPLATE, read_only=True)
    cr = wb["Control Register"]
    assert l2 == {r[0] for r in cr.iter_rows(min_row=5, max_row=325, values_only=True) if r[9] == "Yes"}


def test_fedramp_levels():
    fr = rows("frameworks/fedramp-rev5-baselines.csv")
    count = {lv: sum(1 for r in fr if r[lv]) for lv in ("li_saas", "low", "moderate", "high")}
    assert count == {"li_saas": 156, "low": 156, "moderate": 323, "high": 410}
    for r in fr:  # cumulative: Low within Moderate within High
        assert not r["low"] or r["moderate"]
        assert not r["moderate"] or r["high"]


def test_cmmc_levels_and_mappings():
    cm = rows("frameworks/cmmc-2.0.csv")
    assert sum(1 for r in cm if r["level1"]) == 17
    assert sum(1 for r in cm if r["level2"]) == 110
    assert sum(1 for r in cm if r["level3"]) == 24
    assert all(r["level2"] for r in cm if r["level1"])
    reg = bc.build_rows(bc.control_catalog(), bc.load_olir(bc.control_catalog())[0])["CMMC 2.0"]
    assert all(r["nist"] for r in reg), [r["id"] for r in reg if not r["nist"]]
    assert {r["basis"].split(" ")[0] for r in reg} == {"derived", "inferred", "authoritative"}


def test_gdpr_rows_all_mapped_and_inferred():
    ids = {r["id"] for r in rows("frameworks/gdpr.csv")}
    m = rows("mappings/gdpr-to-nist-800-53r5.csv")
    assert {r["gdpr_id"] for r in m} == ids
    assert {r["basis"] for r in m} == {"inferred"}


def test_olir_iso_refs_resolve_to_known_ids(catalog):
    olir, notes = bc.load_olir(catalog)
    known = {r["id"] for r in rows("frameworks/iso27001-2022-annex-a.csv")}
    clauses = {r["id"] for r in rows("frameworks/iso27001-2022-clauses.csv")}
    for refs in olir.values():
        for t in refs["ISO"]:
            if t.startswith("A"):
                assert t in known, t
            else:
                assert t in clauses or any(c.startswith(t + ".") for c in clauses), t
    assert any("c6.11" in n for n in notes)


def test_sources_registry_files_exist():
    src = yaml.safe_load((ROOT / "data/sources/sources.yaml").read_text())["sources"]
    for s in src:
        for f in str(s.get("file", "")).split(","):
            f = f.strip()
            if f:
                assert (ROOT / f).exists(), f


def test_no_em_dashes_anywhere():
    for p in ROOT.rglob("*"):
        if p.is_file() and p.suffix in {".py", ".md", ".csv", ".yaml", ".tsv", ".json"}:
            assert chr(0x2014) not in p.read_text(encoding="utf-8"), p


# ------------------------------------------------------------------------------------ build

UNTOUCHED_EXCEPT = {  # tab -> predicate(row, col) for cells the generator is allowed to write
    "Control Register": lambda r, c: r == 4 and 6 <= c <= 9,  # tier headers, checked below
    "README": lambda r, c: r >= 38,
    "Dashboard": lambda r, c: r >= 38,
    "Crosswalk": lambda r, c: c >= 15 or (r == 4 and 5 <= c <= 8),
    "Change Log": lambda r, c: r >= 4,
}


def test_existing_tabs_formulas_and_names_unchanged(built):
    a = openpyxl.load_workbook(TEMPLATE)
    b = openpyxl.load_workbook(built)
    assert dict(a.defined_names.items()).keys() == dict(b.defined_names.items()).keys()
    for name, dn in a.defined_names.items():
        assert b.defined_names[name].attr_text == dn.attr_text
    for ws in a:
        wb2 = b[bc.TIER_RENAMES.get(ws.title, ws.title)]
        allowed = UNTOUCHED_EXCEPT.get(ws.title, lambda r, c: False)
        for row in ws.iter_rows():
            for c in row:
                if not allowed(c.row, c.column):
                    assert wb2.cell(c.row, c.column).value == c.value, (ws.title, c.coordinate)
        assert len(wb2.data_validations.dataValidation) == len(ws.data_validations.dataValidation), ws.title
        assert wb2.freeze_panes == ws.freeze_panes
    # tier tabs and their headers carry the program name
    for tab, cells in bc.TIER_HEADER_CELLS.items():
        assert [b[tab][x].value for x in cells] == list(bc.TIER_RENAMES.values())
    # template order kept, new tabs inserted between template tabs
    renamed = [bc.TIER_RENAMES.get(s, s) for s in a.sheetnames]
    order = [s for s in b.sheetnames if s in renamed]
    assert order == renamed
    for t in bc.GENERATED_TABS:
        assert t in b.sheetnames


def test_rebuild_keeps_manual_columns(built, tmp_path):
    wb = openpyxl.load_workbook(built)
    ws = wb["ISO 27001 Annex A"]
    heads = [ws.cell(4, c).value for c in range(1, ws.max_column + 1)]
    ws.cell(5, heads.index("Owner") + 1, "Synthetic Owner")
    ws.cell(6, heads.index("Applicable (SoA)") + 1, "No")
    ws.cell(6, heads.index("SoA Justification") + 1, "Synthetic justification")
    filled = tmp_path / "filled.xlsx"
    wb.save(filled)
    out = tmp_path / "rebuilt.xlsx"
    bc.build(filled, out, "2026-12-05")
    ws2 = openpyxl.load_workbook(out)["ISO 27001 Annex A"]
    assert ws2.cell(5, heads.index("Owner") + 1).value == "Synthetic Owner"
    assert ws2.cell(6, heads.index("SoA Justification") + 1).value == "Synthetic justification"
    log = openpyxl.load_workbook(out)["Change Log"]
    assert sum(1 for r in range(4, 20) if log.cell(r, 2).value == "build_crosswalk.py") == 1


def test_refuses_to_overwrite_input(tmp_path):
    p = tmp_path / "x.xlsx"
    shutil.copy(TEMPLATE, p)
    with pytest.raises(SystemExit):
        bc.main(["--in", str(p), "--out", str(p)])


@pytest.mark.skipif(shutil.which("soffice") is None, reason="LibreOffice not installed")
def test_formulas_calculate_without_errors(built, tmp_path):
    wb = openpyxl.load_workbook(built)
    cr = wb["Control Register"]
    for r in range(5, 326):
        if cr.cell(r, 1).value in ("AC-1", "AC-3", "AC-6", "PS-3"):
            cr.cell(r, 19).value, cr.cell(r, 20).value = "Implemented", "Accepted"
    src = tmp_path / "status.xlsx"
    wb.save(src)
    subprocess.run(["soffice", "--headless", "--calc", "--convert-to", "xlsx", "--outdir", str(tmp_path / "lo"),
                    str(src)], check=True, capture_output=True, timeout=600)
    calc = openpyxl.load_workbook(tmp_path / "lo" / "status.xlsx", data_only=True)
    for ws in calc:
        for row in ws.iter_rows():
            for c in row:
                assert not (isinstance(c.value, str) and c.value[:1] == "#" and c.value[1:4].isupper()), \
                    (ws.title, c.coordinate, c.value)
    iso = calc["ISO 27001 Annex A"]
    heads = [iso.cell(4, c).value for c in range(1, iso.max_column + 1)]
    byid = {iso.cell(r, 1).value: r for r in range(5, 98)}
    st = heads.index("Derived Status (A)") + 1
    assert iso.cell(byid["A5.15"], st).value == "Met (derived)"      # AC-1, AC-3, AC-6 all Met
    assert iso.cell(byid["A6.1"], st).value == "Met (derived)"       # PS-3 Met
    assert iso.cell(byid["A8.13"], st).value == "Not Assessed"
    assert iso.cell(byid["A5.1"], st).value == "Partial (derived)"   # AC-1 Met, other -1 policies not
    dash = calc["Dashboard"]
    req = {dash.cell(r, 1).value: dash.cell(r, 2).value for r in range(42, 58)}
    assert (req["FedRAMP LI-SaaS"], req["FedRAMP Low"], req["FedRAMP Moderate"], req["FedRAMP High"]) == \
        (156, 156, 323, 410)
    assert (req["CMMC Level 1"], req["CMMC Level 2"], req["CMMC Level 3 (800-172 only)"]) == (17, 110, 24)
    assert (req["TX-RAMP L1"], req["GDPR"]) == (117, 37)


def test_committed_workbook_is_current(built):
    """The committed generated workbook must match a fresh build (cell values)."""
    if not GENERATED.exists():
        pytest.skip("generated workbook not committed")
    a, b = openpyxl.load_workbook(GENERATED), openpyxl.load_workbook(built)
    assert a.sheetnames == b.sheetnames
    for ws in b:
        for row in ws.iter_rows():
            for c in row:
                if ws.title == "Change Log" and c.column == 1:
                    continue
                assert a[ws.title].cell(c.row, c.column).value == c.value, (ws.title, c.coordinate)
