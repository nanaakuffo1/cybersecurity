"""Tests for entra_privilege_audit.py. Synthetic data only; no network calls.

Run from the entra-privilege-audit folder:
    python -m unittest discover -s tests -v
"""

import csv
import hashlib
import shutil
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import entra_privilege_audit as epa  # noqa: E402

FIXTURES = HERE / "fixtures"
EVIDENCE = FIXTURES / "evidence"
APPROVED = FIXTURES / "approved-access.csv"
NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)


def run():
    return epa.analyze(epa.load_evidence(EVIDENCE), epa.load_approved(APPROVED), NOW)


def pairs(findings):
    return {(f["check_id"], f["principal"]) for f in findings}


def by(findings, check, principal):
    return [f for f in findings if f["check_id"] == check and f["principal"] == principal]


class AnalyzeTests(unittest.TestCase):
    def setUp(self):
        self.findings, self.roster = run()
        self.p = pairs(self.findings)

    def test_unapproved_global_admin_is_critical(self):
        f = by(self.findings, "EPA-01", "j.doe@lab.example")
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]["severity"], "critical")

    def test_approved_holders_not_flagged_as_unapproved(self):
        for upn in ("ga.one@lab.example", "breakglass01@lab.example", "helpdesk.lead@lab.example",
                    "analyst@lab.example"):
            self.assertNotIn(("EPA-01", upn), self.p)

    def test_service_principal_matched_by_object_id(self):
        sp = "00000000-0000-4000-8000-0000000000a1"
        self.assertNotIn(("EPA-01", sp), self.p)
        f = by(self.findings, "EPA-09", sp)
        self.assertEqual(f[0]["severity"], "medium")  # Application Administrator is a critical role

    def test_expired_approval(self):
        f = by(self.findings, "EPA-02", "old.admin@lab.example")
        self.assertEqual(f[0]["severity"], "high")
        self.assertIn("2026-03-01", f[0]["detail"])

    def test_stale_approved_entry(self):
        self.assertIn(("EPA-03", "former.sec@lab.example"), self.p)

    def test_privileged_user_without_mfa(self):
        f = by(self.findings, "EPA-04", "j.doe@lab.example")
        self.assertEqual(f[0]["severity"], "critical")
        self.assertNotIn(("EPA-04", "ga.one@lab.example"), self.p)
        # Non-privileged user without MFA is out of scope for this audit.
        self.assertNotIn(("EPA-04", "regular.user@lab.example"), self.p)

    def test_dormant_privileged_accounts(self):
        self.assertIn(("EPA-05", "breakglass01@lab.example"), self.p)
        # Non-interactive sign-in on 2026-10-01 is 61 days before NOW.
        self.assertIn(("EPA-05", "analyst@lab.example"), self.p)
        self.assertNotIn(("EPA-05", "ga.one@lab.example"), self.p)
        # en-US PowerShell date format is parsed, so j.doe is recent.
        self.assertNotIn(("EPA-05", "j.doe@lab.example"), self.p)
        # Disabled accounts get EPA-06, not EPA-05.
        self.assertNotIn(("EPA-05", "old.admin@lab.example"), self.p)

    def test_disabled_account_holds_role(self):
        self.assertIn(("EPA-06", "old.admin@lab.example"), self.p)

    def test_guest_with_role(self):
        f = by(self.findings, "EPA-07", "partner_vendor.example#EXT#@lab.example")
        self.assertEqual(f[0]["severity"], "critical")

    def test_global_admin_count(self):
        f = by(self.findings, "EPA-08", "<tenant>")
        self.assertEqual(len(f), 1)
        self.assertIn("5 Global Administrator", f[0]["detail"])

    def test_no_evidence_gap_when_all_files_present(self):
        self.assertNotIn(("EPA-10", "<tenant>"), self.p)

    def test_every_finding_has_controls(self):
        for f in self.findings:
            self.assertTrue(f["controls"].startswith("NIST-800-53-r5:"))

    def test_sorted_by_severity(self):
        ranks = [epa.SEVERITY_ORDER[f["severity"]] for f in self.findings]
        self.assertEqual(ranks, sorted(ranks))

    def test_roster(self):
        self.assertEqual(len(self.roster), 8)
        row = next(r for r in self.roster if r["principal"] == "j.doe@lab.example")
        self.assertEqual(row["approved"], "no")
        self.assertEqual(row["mfa_registered"], "False")


class MissingDataTests(unittest.TestCase):
    def test_missing_optional_files_reported_as_gaps(self):
        with tempfile.TemporaryDirectory() as tmp:
            shutil.copy(EVIDENCE / "entra-admin-roles.csv", tmp)
            findings, _ = epa.analyze(epa.load_evidence(Path(tmp)), epa.load_approved(APPROVED), NOW)
        gaps = [f["detail"] for f in findings if f["check_id"] == "EPA-10"]
        self.assertEqual(len(gaps), 2)
        self.assertFalse(any(f["check_id"] in ("EPA-04", "EPA-05", "EPA-06", "EPA-07") for f in findings))

    def test_no_sign_in_data_reported(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("entra-admin-roles.csv", "entra-mfa-registration.csv"):
                shutil.copy(EVIDENCE / name, tmp)
            with (EVIDENCE / "entra-users.csv").open(encoding="utf-8") as src, \
                    (Path(tmp) / "entra-users.csv").open("w", newline="", encoding="utf-8") as dst:
                rows = list(csv.DictReader(src))
                w = csv.DictWriter(dst, fieldnames=list(rows[0]))
                w.writeheader()
                for r in rows:
                    r["lastSignIn"] = r["lastNonInteractiveSignIn"] = ""
                    w.writerow(r)
            findings, _ = epa.analyze(epa.load_evidence(Path(tmp)), epa.load_approved(APPROVED), NOW)
        self.assertTrue(any(f["check_id"] == "EPA-10" and "P1" in f["detail"] for f in findings))
        self.assertFalse(any(f["check_id"] == "EPA-05" for f in findings))

    def test_empty_mfa_file_is_a_gap_not_false_positives(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("entra-admin-roles.csv", "entra-users.csv"):
                shutil.copy(EVIDENCE / name, tmp)
            (Path(tmp) / "entra-mfa-registration.csv").write_text("", encoding="utf-8")
            findings, _ = epa.analyze(epa.load_evidence(Path(tmp)), epa.load_approved(APPROVED), NOW)
        self.assertFalse(any(f["check_id"] == "EPA-04" for f in findings))
        self.assertTrue(any(f["check_id"] == "EPA-10" and "MFA" in f["detail"] for f in findings))

    def test_roles_file_required(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(epa.InputError):
                epa.load_evidence(Path(tmp))

    def test_type_column_optional(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / "entra-admin-roles.csv").write_text(
                '"role","id","upn"\n"Global Administrator","x1","ga.one@lab.example"\n"Global Administrator","g1",""\n',
                encoding="utf-8")
            findings, _ = epa.analyze(epa.load_evidence(Path(tmp)), epa.load_approved(APPROVED), NOW)
        self.assertIn(("EPA-09", "g1"), pairs(findings))
        self.assertNotIn(("EPA-09", "ga.one@lab.example"), pairs(findings))

    def test_bom_is_handled(self):
        with tempfile.TemporaryDirectory() as tmp:
            text = (EVIDENCE / "entra-admin-roles.csv").read_text(encoding="utf-8")
            (Path(tmp) / "entra-admin-roles.csv").write_text("﻿" + text, encoding="utf-8")
            findings, roster = epa.analyze(epa.load_evidence(Path(tmp)), epa.load_approved(APPROVED), NOW)
        self.assertEqual(len(roster), 8)


def _pascal_users(tmp):
    """Copy the fixtures, with entra-users.csv headers cased the way the real export writes them.

    Export-Csv keeps the Graph object's own casing (UserPrincipalName, AccountEnabled, UserType),
    seen on a real Entra ID Free tenant on Dec 29, 2026. Only the script's own calculated
    columns (lastSignIn, lastNonInteractiveSignIn) stay camelCase.
    """
    for name in ("entra-admin-roles.csv", "entra-mfa-registration.csv"):
        shutil.copy(EVIDENCE / name, tmp)
    lines = (EVIDENCE / "entra-users.csv").read_text(encoding="utf-8").splitlines()
    cols = [c.strip('"') for c in lines[0].split(",")]
    cols = [c if c.startswith("last") else c[0].upper() + c[1:] for c in cols]
    lines[0] = ",".join(f'"{c}"' for c in cols)
    (Path(tmp) / "entra-users.csv").write_text("\n".join(lines) + "\n", encoding="utf-8")


class HeaderCaseTests(unittest.TestCase):
    def test_pascal_case_users_file_runs_account_checks(self):
        with tempfile.TemporaryDirectory() as tmp:
            _pascal_users(tmp)
            findings, roster = epa.analyze(epa.load_evidence(Path(tmp)), epa.load_approved(APPROVED), NOW)
        p = pairs(findings)
        self.assertIn(("EPA-06", "old.admin@lab.example"), p)
        self.assertIn(("EPA-07", "partner_vendor.example#EXT#@lab.example"), p)
        self.assertIn(("EPA-05", "breakglass01@lab.example"), p)
        row = next(r for r in roster if r["principal"] == "old.admin@lab.example")
        self.assertEqual(row["account_enabled"], "False")

    def test_pascal_case_gives_same_findings_as_camel_case(self):
        with tempfile.TemporaryDirectory() as tmp:
            _pascal_users(tmp)
            pascal, _ = epa.analyze(epa.load_evidence(Path(tmp)), epa.load_approved(APPROVED), NOW)
        camel, _ = run()
        self.assertEqual(pascal, camel)

    def test_users_file_matching_no_role_holder_is_a_gap(self):
        with tempfile.TemporaryDirectory() as tmp:
            for name in ("entra-admin-roles.csv", "entra-mfa-registration.csv"):
                shutil.copy(EVIDENCE / name, tmp)
            (Path(tmp) / "entra-users.csv").write_text(
                '"Name","Login"\n"Someone","someone@lab.example"\n', encoding="utf-8")
            findings, _ = epa.analyze(epa.load_evidence(Path(tmp)), epa.load_approved(APPROVED), NOW)
        gaps = [f["detail"] for f in findings if f["check_id"] == "EPA-10"]
        self.assertTrue(any("no row for any role holder" in g for g in gaps), gaps)


class OutputTests(unittest.TestCase):
    def test_refuses_toolkit_folder(self):
        with self.assertRaises(epa.InputError):
            epa.resolve_output_dir(str(HERE))

    def test_refuses_git_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / ".git").mkdir()
            with self.assertRaises(epa.InputError):
                epa.resolve_output_dir(str(Path(tmp) / "out"))

    def test_main_writes_run_folder_with_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc = epa.main(["--evidence", str(EVIDENCE), "--approved", str(APPROVED), "--output-path", tmp], now=NOW)
            self.assertEqual(rc, 0)
            run_dir = Path(tmp) / "entra-privilege-audit_20261201T000000Z"
            names = sorted(p.name for p in run_dir.iterdir())
            self.assertEqual(names, ["manifest-sha256.txt", "privilege-findings.csv",
                                     "privileged-roster.csv", "summary.json"])
            for line in (run_dir / "manifest-sha256.txt").read_text().splitlines():
                digest, name = line.split("  ")
                self.assertEqual(hashlib.sha256((run_dir / name).read_bytes()).hexdigest(), digest)

    def test_main_rejects_bad_output(self):
        rc = epa.main(["--evidence", str(EVIDENCE), "--approved", str(APPROVED), "--output-path", str(HERE)], now=NOW)
        self.assertEqual(rc, 2)


class SafetyTests(unittest.TestCase):
    def test_no_network_or_cloud_imports(self):
        src = (HERE.parent / "entra_privilege_audit.py").read_text(encoding="utf-8")
        for banned in ("import requests", "urllib.request", "import http", "import socket", "msal", "azure"):
            self.assertNotIn(banned, src)


if __name__ == "__main__":
    unittest.main()
