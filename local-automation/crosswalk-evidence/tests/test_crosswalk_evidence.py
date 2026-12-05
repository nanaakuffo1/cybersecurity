"""Tests for crosswalk_evidence.py. Pack v1.0. Synthetic data only.

Uses the synthetic Prowler and aws-iam-audit fixtures from the sibling folders and the
committed crosswalk workbook (synthetic, no statuses filled in), copied to a temp folder.

Run from the crosswalk-evidence folder:
    python -m unittest discover -s tests -v
"""

import json
import shutil
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOOLKIT = HERE.parents[1]
REPO = TOOLKIT.parent
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(TOOLKIT / "aws-iam-audit"))

import crosswalk_evidence as ce  # noqa: E402
import aws_iam_audit as iam  # noqa: E402

WORKBOOK = REPO / "compliance-automation" / "control-crosswalk" / "workbook" / "Control_Readiness_Crosswalk.xlsx"
NOW = datetime(2026, 12, 5, 7, 0, tzinfo=timezone.utc)


def register(path):
    import openpyxl
    ws = openpyxl.load_workbook(path)["Control Register"]
    heads = {ws.cell(4, c).value: c for c in range(1, ws.max_column + 1)}
    rows = {ws.cell(r, 1).value: r for r in range(5, ws.max_row + 1) if ws.cell(r, 1).value}
    return ws, heads, rows


@unittest.skipUnless(WORKBOOK.exists(), "crosswalk workbook not in this copy")
class ProwlerRun(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        base = Path(self.tmp.name)
        self.run_dir = base / "prowler-scan_aws_20261201T000000Z"
        shutil.copytree(TOOLKIT / "prowler-scan" / "tests" / "fixtures" / "prowler", self.run_dir / "prowler")
        ce.grc.convert(self.run_dir)
        self.wb = base / "Control_Readiness_Crosswalk.xlsx"
        shutil.copy(WORKBOOK, self.wb)
        self.out_root = base / "evidence"
        self.out_root.mkdir()
        self.out = ce.run(self.wb, [self.run_dir], "A", self.out_root, now=NOW)
        self.book = next(self.out.glob("*.xlsx"))

    def tearDown(self):
        self.tmp.cleanup()

    def test_input_workbook_unchanged(self):
        self.assertEqual(self.wb.read_bytes(), WORKBOOK.read_bytes())

    def test_outputs_and_manifest(self):
        names = {p.name for p in self.out.iterdir()}
        self.assertTrue({"evidence-rollup.csv", "summary.json", "manifest-sha256.txt", self.book.name} <= names)
        manifest = (self.out / "manifest-sha256.txt").read_text()
        self.assertIn("evidence-rollup.csv", manifest)
        summary = json.loads((self.out / "summary.json").read_text())
        self.assertEqual(summary["system"], "A")
        self.assertEqual(summary["accepted_changes"], [])

    def test_results_per_control(self):
        ws, h, rows = register(self.book)
        res = lambda cid: ws.cell(rows[cid], h["Auto Result - System A"]).value  # noqa: E731
        # root MFA fails in the fixture, and runbook control 2 maps to IA-2(1)
        self.assertEqual(res("IA-2(1)"), "Fail")
        self.assertIn("sha256:", ws.cell(rows["IA-2(1)"], h["Auto Evidence - System A"]).value)
        # no scanner check maps to physical controls
        self.assertEqual(res("PE-3"), ce.MANUAL_NEEDED)
        self.assertEqual(ws.cell(rows["PE-3"], h["Automated Coverage"]).value, ce.MANUAL_NEEDED)
        # system B untouched
        self.assertIsNone(ws.cell(rows["IA-2(1)"], h["Auto Result - System B"]).value)

    def test_manual_status_untouched(self):
        ws, h, rows = register(self.book)
        for r in rows.values():
            self.assertIsNone(ws.cell(r, h["Impl. Status - System A"]).value)
            self.assertIsNone(ws.cell(r, h["Evidence Status - System A"]).value)

    def test_rerun_keeps_accept_column_and_applies_only_when_asked(self):
        import openpyxl
        wb = openpyxl.load_workbook(self.book)
        ws = wb["Control Register"]
        _, h, rows = register(self.book)
        passing = [c for c, r in rows.items() if ws.cell(r, h["Auto Result - System A"]).value == "Pass"
                   and ws.cell(r, h["Automated Coverage"]).value == "Full"]
        failing = [c for c, r in rows.items() if ws.cell(r, h["Auto Result - System A"]).value == "Fail"]
        self.assertTrue(passing and failing, "fixture should give at least one full Pass and one Fail")
        for c in (passing[0], failing[0]):
            ws.cell(rows[c], h["Accept Auto? - System A"], "Yes")
        filled = self.out_root / "filled.xlsx"
        wb.save(filled)

        out2 = ce.run(filled, [self.run_dir], "A", self.out_root, now=NOW.replace(hour=8))
        ws2, h2, rows2 = register(next(out2.glob("*.xlsx")))
        self.assertEqual(ws2.cell(rows2[passing[0]], h2["Accept Auto? - System A"]).value, "Yes")
        self.assertIsNone(ws2.cell(rows2[passing[0]], h2["Impl. Status - System A"]).value)

        out3 = ce.run(filled, [self.run_dir], "A", self.out_root, apply_accepted=True, now=NOW.replace(hour=9))
        ws3, h3, rows3 = register(next(out3.glob("*.xlsx")))
        self.assertEqual(ws3.cell(rows3[passing[0]], h3["Impl. Status - System A"]).value, "Implemented")
        self.assertEqual(ws3.cell(rows3[passing[0]], h3["Evidence Status - System A"]).value, "Accepted")
        self.assertIsNone(ws3.cell(rows3[failing[0]], h3["Impl. Status - System A"]).value)  # Fail never applied
        changes = json.loads((out3 / "summary.json").read_text())["accepted_changes"]
        self.assertEqual([c["control"] for c in changes], [passing[0]])
        runs_tab = ws3.parent["Automated Evidence"]
        loaded = [runs_tab.cell(r, 3).value for r in range(5, runs_tab.max_row + 1) if runs_tab.cell(r, 3).value]
        self.assertEqual(len(loaded), 2)  # first load carried in the filled copy, plus this one

    def test_tampered_findings_refused(self):
        with open(self.run_dir / "grc-findings.jsonl", "a", encoding="utf-8") as fh:
            fh.write("\n")
        with self.assertRaises(ce.InputError):
            ce.run(self.wb, [self.run_dir], "A", self.out_root, now=NOW)


class FailOnlySource(unittest.TestCase):
    def test_iam_audit_absence_is_not_a_pass(self):
        with tempfile.TemporaryDirectory() as tmp:
            raw = iam.load_offline(TOOLKIT / "aws-iam-audit" / "tests" / "fixtures")
            findings, rows = iam.run_analysis(raw, NOW)
            run_dir, _ = iam.write_outputs(Path(tmp), raw, findings, rows, NOW, {"offline": True})
            ce.grc.convert(run_dir)
            runs, docs = ce.load_runs([run_dir])
            roll = ce.rollup(docs, runs, ce.coverage_by_control(), ce.fail_only_controls())
            self.assertNotIn("Pass", {v["result"] for v in roll.values()})
            self.assertEqual(roll["IA-2(1)"]["result"], "Fail")


class Guards(unittest.TestCase):
    def test_output_inside_toolkit_refused(self):
        with self.assertRaises(ce.InputError):
            ce.check_output_path(str(HERE))

    def test_output_inside_git_tree_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / ".git").mkdir()
            (Path(tmp) / "out").mkdir()
            with self.assertRaises(ce.InputError):
                ce.check_output_path(str(Path(tmp) / "out"), toolkit_root=Path(tmp) / "toolkit")

    def test_workbook_inside_git_tree_refused(self):
        if WORKBOOK.exists() and (REPO / ".git").exists():
            with self.assertRaises(ce.InputError):
                ce.check_workbook(str(WORKBOOK))

    def test_missing_findings_file(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(ce.InputError):
                ce.verify_findings(Path(tmp))


if __name__ == "__main__":
    unittest.main()
