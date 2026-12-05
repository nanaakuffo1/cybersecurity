"""Tests for aws_iam_audit.py. Synthetic data only; no AWS calls.

Run from the aws-iam-audit folder:
    python -m unittest discover -s tests -v
"""

import csv
import hashlib
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import aws_iam_audit as audit  # noqa: E402

FIXTURES = HERE / "fixtures"
NOW = datetime(2026, 12, 1, tzinfo=timezone.utc)


def checks(findings):
    return {(f["check_id"], f["principal"]) for f in findings}


class CredentialReportTests(unittest.TestCase):
    def setUp(self):
        raw = audit.load_offline(FIXTURES)
        self.findings = audit.analyze_credential_report(raw["credential_report"], NOW)

    def test_root_findings(self):
        c = checks(self.findings)
        self.assertIn(("ROOT_NO_MFA", "<root_account>"), c)
        self.assertIn(("ROOT_ACCESS_KEY_ACTIVE", "<root_account>"), c)
        self.assertIn(("ROOT_RECENTLY_USED", "<root_account>"), c)

    def test_console_user_without_mfa(self):
        c = checks(self.findings)
        self.assertIn(("CONSOLE_USER_NO_MFA", "bob.example"), c)
        self.assertNotIn(("CONSOLE_USER_NO_MFA", "alice.example"), c)
        self.assertNotIn(("CONSOLE_USER_NO_MFA", "svc-backup"), c)

    def test_password_unused(self):
        c = checks(self.findings)
        self.assertIn(("CONSOLE_PASSWORD_UNUSED", "bob.example"), c)
        self.assertNotIn(("CONSOLE_PASSWORD_UNUSED", "alice.example"), c)

    def test_key_age_and_unused(self):
        bob = [f for f in self.findings if f["principal"] == "bob.example"]
        old = [f for f in bob if f["check_id"] == "ACCESS_KEY_OLD"]
        unused = [f for f in bob if f["check_id"] == "ACCESS_KEY_UNUSED"]
        self.assertEqual(len(old), 1)
        self.assertIn("key 1", old[0]["detail"])
        # Key 2 is 61 days old and never used: under the 90 day window.
        self.assertEqual(unused, [])
        self.assertNotIn(("ACCESS_KEY_OLD", "svc-backup"), checks(self.findings))

    def test_thresholds_are_parameters(self):
        raw = audit.load_offline(FIXTURES)
        tight = audit.analyze_credential_report(raw["credential_report"], NOW, key_max_age_days=30, unused_days=30)
        c = checks(tight)
        self.assertIn(("ACCESS_KEY_OLD", "svc-backup"), c)
        self.assertIn(("ACCESS_KEY_UNUSED", "bob.example"), c)


class PrivilegeTests(unittest.TestCase):
    def setUp(self):
        raw = audit.load_offline(FIXTURES)
        self.rows, self.findings = audit.analyze_privileged(raw["authorization_details"], NOW)

    def test_group_admin_inherited_by_user(self):
        alice = [r for r in self.rows if r["principal"] == "alice.example"]
        self.assertEqual(len(alice), 1)
        self.assertEqual(alice[0]["privilege"], "AdministratorAccess")
        self.assertTrue(alice[0]["source"].startswith("group:platform-admins/"))
        self.assertIn(("PRIVILEGED_IAM_USER", "alice.example"), checks(self.findings))

    def test_url_encoded_inline_policy(self):
        bob = [r for r in self.rows if r["principal"] == "bob.example"]
        self.assertEqual([r["privilege"] for r in bob], ['Allow "iam:*" on "*"'])

    def test_customer_managed_default_version_only(self):
        bg = [r for r in self.rows if r["principal"] == "break-glass-admin"]
        self.assertEqual([r["privilege"] for r in bg], ['Allow "*" on "*"'])
        self.assertEqual(bg[0]["last_used"], "never")

    def test_unused_roles(self):
        c = checks(self.findings)
        self.assertIn(("PRIVILEGED_ROLE_UNUSED", "break-glass-admin"), c)
        self.assertIn(("ROLE_UNUSED", "old-migration-role"), c)
        self.assertNotIn(("ROLE_UNUSED", "app-reader"), c)

    def test_service_linked_roles_skipped(self):
        names = {f["principal"] for f in self.findings} | {r["principal"] for r in self.rows}
        self.assertNotIn("AWSServiceRoleForSupport", names)

    def test_non_privileged_user_not_listed(self):
        self.assertNotIn("svc-backup", {r["principal"] for r in self.rows})

    def test_notaction_is_broad(self):
        doc = {"Statement": [{"Effect": "Allow", "NotAction": "iam:*", "Resource": "*"}]}
        self.assertEqual(audit.broad_statements(doc), ["Allow with NotAction"])

    def test_deny_is_ignored(self):
        doc = {"Statement": {"Effect": "Deny", "Action": "*", "Resource": "*"}}
        self.assertEqual(audit.broad_statements(doc), [])


class AccessAnalyzerTests(unittest.TestCase):
    def test_active_findings_only(self):
        raw = audit.load_offline(FIXTURES)
        f = audit.analyze_access_analyzer(raw["analyzers"], raw["access_analyzer_findings"])
        self.assertEqual(len(f), 1)
        self.assertEqual(f[0]["check_id"], "ACCESS_ANALYZER_ExternalAccess")
        self.assertEqual(f[0]["severity"], "high")

    def test_no_analyzer(self):
        f = audit.analyze_access_analyzer([], [])
        self.assertEqual([x["check_id"] for x in f], ["ACCESS_ANALYZER_NONE"])


class OutputGuardTests(unittest.TestCase):
    def test_rejects_toolkit_folder(self):
        with self.assertRaises(audit.OutputPathError):
            audit.resolve_output_dir(str(audit.TOOLKIT_ROOT / "results"))

    def test_rejects_git_working_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            repo = Path(tmp) / "somerepo"
            (repo / ".git").mkdir(parents=True)
            with self.assertRaises(audit.OutputPathError):
                audit.resolve_output_dir(str(repo / "out"), toolkit_root=Path(tmp) / "toolkit")

    def test_rejects_empty(self):
        with self.assertRaises(audit.OutputPathError):
            audit.resolve_output_dir("  ")

    def test_accepts_outside_location(self):
        with tempfile.TemporaryDirectory() as tmp:
            out = audit.resolve_output_dir(str(Path(tmp) / "evidence"), toolkit_root=Path(tmp) / "toolkit")
            self.assertEqual(out, (Path(tmp) / "evidence").resolve())

    def test_main_refuses_bad_path_without_writing(self):
        bad = audit.TOOLKIT_ROOT / "should-not-exist"
        rc = audit.main(["--output-path", str(bad), "--offline-input", str(FIXTURES)])
        self.assertEqual(rc, 2)
        self.assertFalse(bad.exists())


class EndToEndOfflineTests(unittest.TestCase):
    def test_offline_run_writes_expected_files_and_manifest(self):
        with tempfile.TemporaryDirectory() as tmp:
            raw = audit.load_offline(FIXTURES)
            findings, rows = audit.run_analysis(raw, NOW)
            run_dir, counts = audit.write_outputs(Path(tmp), raw, findings, rows, NOW, {"offline": True})
            for name in ["findings.csv", "privileged-principals.csv", "summary.json", "manifest-sha256.txt",
                         "raw/credential-report.csv", "raw/account-authorization-details.json",
                         "raw/access-analyzer.json"]:
                self.assertTrue((run_dir / name).is_file(), name)
            self.assertEqual(counts["critical"], 2)
            with open(run_dir / "findings.csv", newline="", encoding="utf-8") as fh:
                first = next(csv.DictReader(fh))
            self.assertEqual(first["severity"], "critical")
            for line in (run_dir / "manifest-sha256.txt").read_text().splitlines():
                digest, rel = line.split("  ", 1)
                self.assertEqual(hashlib.sha256((run_dir / rel).read_bytes()).hexdigest(), digest)


if __name__ == "__main__":
    unittest.main()
