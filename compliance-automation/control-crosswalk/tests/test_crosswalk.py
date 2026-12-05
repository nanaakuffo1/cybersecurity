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
    "README": lambda r, c: r >= 38,
    "Dashboard": lambda r, c: r >= 38,
    "Crosswalk": lambda r, c: c >= 15,
    "Change Log": lambda r, c: r >= 4,
}


def test_existing_tabs_formulas_and_names_unchanged(built):
    a = openpyxl.load_workbook(TEMPLATE)
    b = openpyxl.load_workbook(built)
    assert dict(a.defined_names.items()).keys() == dict(b.defined_names.items()).keys()
    for name, dn in a.defined_names.items():
        assert b.defined_names[name].attr_text == dn.attr_text
    for ws in a:
        wb2 = b[ws.title]
        allowed = UNTOUCHED_EXCEPT.get(ws.title, lambda r, c: False)
        for row in ws.iter_rows():
            for c in row:
                if not allowed(c.row, c.column):
                    assert wb2.cell(c.row, c.column).value == c.value, (ws.title, c.coordinate)
        assert len(wb2.data_validations.dataValidation) == len(ws.data_validations.dataValidation), ws.title
        assert wb2.freeze_panes == ws.freeze_panes
    # template order kept, new tabs inserted before Action Plan / Change Log
    order = [s for s in b.sheetnames if s in a.sheetnames]
    assert order == a.sheetnames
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
