"""Tests for run_prowler_scan.py. Synthetic data only; Prowler is never executed.

Run from the prowler-scan folder:
    python -m unittest discover -s tests -v
"""

import csv
import glob
import importlib.util
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import run_prowler_scan as scan  # noqa: E402

FIXTURES = HERE / "fixtures"


def parse(argv):
    return scan.build_parser().parse_args(argv)


class CommandTests(unittest.TestCase):
    def test_aws_command_is_read_only_and_local(self):
        args = parse(["aws", "--output-path", "/tmp/x", "--profile", "audit", "--region", "us-east-1"])
        cmd = scan.build_command(args, Path("/tmp/x/run/prowler"))
        self.assertEqual(cmd[:2], ["prowler", "aws"])
        self.assertIn("--output-directory", cmd)
        self.assertEqual(cmd[cmd.index("--output-directory") + 1], "/tmp/x/run/prowler")
        for f in ("csv", "json-ocsf", "html", "soc2_aws", "nist_800_53_revision_5_aws"):
            self.assertIn(f, cmd)
        self.assertFalse(scan.FORBIDDEN_FLAGS.intersection(cmd))

    def test_m365_defaults_to_az_cli(self):
        cmd = scan.build_command(parse(["m365", "--output-path", "/tmp/x"]), Path("/tmp/p"))
        self.assertIn("--az-cli-auth", cmd)
        self.assertNotIn("--browser-auth", cmd)

    def test_browser_auth_needs_tenant(self):
        with self.assertRaises(SystemExit):
            scan.build_command(parse(["azure", "--output-path", "/tmp/x", "--auth", "browser"]), Path("/tmp/p"))
        cmd = scan.build_command(parse(["azure", "--output-path", "/tmp/x", "--auth", "browser",
                                        "--tenant-id", "00000000-0000-0000-0000-000000000000"]), Path("/tmp/p"))
        self.assertIn("--tenant-id", cmd)

    def test_no_pass_through_of_unknown_flags(self):
        with self.assertRaises(SystemExit):
            parse(["aws", "--output-path", "/tmp/x", "--fixer"])
        with self.assertRaises(SystemExit):
            parse(["aws", "--output-path", "/tmp/x", "--security-hub"])

    def test_dry_run_prints_and_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc = scan.main(["aws", "--output-path", tmp, "--dry-run"])
            self.assertEqual(rc, 0)
            self.assertEqual(list(Path(tmp).iterdir()), [])

    @unittest.skipUnless(importlib.util.find_spec("prowler"), "prowler not installed")
    def test_default_frameworks_exist_in_installed_prowler(self):
        base = Path(importlib.util.find_spec("prowler").submodule_search_locations[0]) / "compliance"
        for provider, names in scan.DEFAULT_COMPLIANCE.items():
            for name in names:
                self.assertTrue((base / provider / f"{name}.json").exists(), name)

    @unittest.skipUnless(importlib.util.find_spec("prowler"), "prowler not installed")
    def test_mapped_check_ids_exist_in_installed_prowler(self):
        base = Path(importlib.util.find_spec("prowler").submodule_search_locations[0]) / "providers"
        for row in scan.load_control_map():
            if row["prowler_check_id"]:
                hits = glob.glob(str(base / row["provider"] / "services" / "*" / row["prowler_check_id"]))
                self.assertTrue(hits, row["prowler_check_id"])


class OutputGuardTests(unittest.TestCase):
    def test_rejects_toolkit_folder(self):
        rc = scan.main(["aws", "--output-path", str(scan.TOOLKIT_ROOT / "out"), "--dry-run"])
        self.assertEqual(rc, 2)

    def test_rejects_git_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / ".git").mkdir()
            with self.assertRaises(scan.OutputPathError):
                scan.resolve_output_dir(str(Path(tmp) / "out"), toolkit_root=Path(tmp) / "toolkit")


class MappingTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.run_dir = Path(self.tmp.name) / "run"
        shutil.copytree(FIXTURES / "prowler", self.run_dir / "prowler")

    def tearDown(self):
        self.tmp.cleanup()

    def controls(self):
        with open(self.run_dir / "control-evidence-summary.csv", newline="", encoding="utf-8") as fh:
            return {r["control_ref"]: r for r in csv.DictReader(fh)}

    def test_control_rollup(self):
        result = scan.map_evidence(self.run_dir, "aws")
        c = self.controls()
        self.assertEqual(c["1"]["status"], "FAIL")   # bob.example without MFA
        self.assertIn("bob.example", c["1"]["failing_resources_sample"])
        self.assertEqual(c["2"]["status"], "FAIL")   # root MFA off
        self.assertEqual(c["obs"]["status"], "PASS")
        self.assertEqual(c["5"]["status"], "NO DATA")  # only finding is muted
        self.assertEqual(c["5"]["muted"], "1")
        self.assertEqual(c["8"]["status"], "NO DATA")  # password policy not in fixture
        self.assertEqual(c["10"]["status"], "MANUAL")
        self.assertEqual(c["10"]["evidence_file"], "")
        self.assertEqual(c["1"]["evidence_file"], "prowler/prowler-aws.csv")
        self.assertEqual(result["findings_rows"], 8)

    def test_provider_filter(self):
        scan.map_evidence(self.run_dir, "aws")
        c = self.controls()
        self.assertNotIn("entra_users_mfa_enabled", c["1"]["checks_mapped"])
        self.assertIn("iam_user_mfa_enabled_console_access", c["1"]["checks_mapped"])

    def test_framework_rollup(self):
        scan.map_evidence(self.run_dir, "aws")
        with open(self.run_dir / "framework-requirements-summary.csv", newline="", encoding="utf-8") as fh:
            rows = {r["requirement_id"]: r for r in csv.DictReader(fh)}
        self.assertEqual(rows["cc_6_1"]["status"], "FAIL")
        self.assertEqual(rows["cc_6_1"]["pass"], "1")
        self.assertEqual(rows["cc_7_2"]["status"], "PASS")
        self.assertEqual(rows["cc_1_3"]["status"], "MANUAL")

    def test_map_only_end_to_end_with_manifest(self):
        rc = scan.main(["aws", "--output-path", self.tmp.name, "--map-only", str(self.run_dir)])
        self.assertEqual(rc, 0)
        manifest = (self.run_dir / "manifest-sha256.txt").read_text().splitlines()
        names = {line.split("  ", 1)[1] for line in manifest}
        self.assertIn("control-evidence-summary.csv", names)
        self.assertIn("prowler/prowler-aws.csv", names)

    def test_map_only_must_be_under_output_path(self):
        with tempfile.TemporaryDirectory() as other:
            rc = scan.main(["aws", "--output-path", other, "--map-only", str(self.run_dir)])
            self.assertEqual(rc, 2)


class ControlMapTests(unittest.TestCase):
    def test_every_repo_control_is_mapped(self):
        repo_map = HERE.parents[2] / "compliance-automation" / "iam-quarterly-audit" / "controls" / "iam-audit-control-mapping.csv"
        if not repo_map.exists():
            self.skipTest("runbook mapping not present in this copy")
        with open(repo_map, newline="", encoding="utf-8") as fh:
            repo_refs = {r["#"] for r in csv.DictReader(fh)}
        mapped = {r["control_ref"] for r in scan.load_control_map()}
        self.assertEqual(repo_refs - mapped, set())


if __name__ == "__main__":
    unittest.main()
