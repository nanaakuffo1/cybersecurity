"""Tests for to_grc_findings.py. Synthetic data only, reusing the sibling scripts' fixtures.

Run from the grc-findings folder:
    python -m unittest discover -s tests -v
"""

import importlib.util
import json
import shutil
import sys
import tempfile
import unittest
from datetime import datetime, timezone
from pathlib import Path

HERE = Path(__file__).resolve().parent
TOOLKIT = HERE.parents[1]
sys.path.insert(0, str(HERE.parent))
sys.path.insert(0, str(TOOLKIT / "aws-iam-audit"))

import to_grc_findings as conv  # noqa: E402
import aws_iam_audit as iam  # noqa: E402

SCHEMA = json.loads((HERE.parent / "schema" / "finding.schema.json").read_text(encoding="utf-8"))
HAS_JSONSCHEMA = importlib.util.find_spec("jsonschema") is not None


def read_jsonl(path):
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def validate_all(testcase, docs):
    if not HAS_JSONSCHEMA:
        testcase.skipTest("jsonschema not installed")
    import jsonschema
    validator = jsonschema.Draft202012Validator(SCHEMA, format_checker=jsonschema.FormatChecker())
    for d in docs:
        errors = sorted(validator.iter_errors(d), key=str)
        testcase.assertEqual(errors, [], f"{d['resource']} -> {errors[:1]}")


class AwsIamAuditConversion(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        now = datetime(2026, 12, 1, tzinfo=timezone.utc)
        raw = iam.load_offline(TOOLKIT / "aws-iam-audit" / "tests" / "fixtures")
        findings, rows = iam.run_analysis(raw, now)
        self.run_dir, _ = iam.write_outputs(Path(self.tmp.name), raw, findings, rows, now, {"offline": True})
        self.out, self.n = conv.convert(self.run_dir)
        self.docs = read_jsonl(self.out)

    def tearDown(self):
        self.tmp.cleanup()

    def test_schema_valid(self):
        validate_all(self, self.docs)

    def test_one_document_per_resource(self):
        ids = [(d["resource"]["type"], d["resource"]["id"]) for d in self.docs]
        self.assertEqual(len(ids), len(set(ids)))
        self.assertEqual(self.n, len(self.docs))

    def test_control_ids_from_shared_map(self):
        bob = next(d for d in self.docs if d["resource"]["id"] == "bob.example")
        pairs = {(e["control_framework"], e["control_id"]) for e in bob["evaluations"]}
        self.assertIn(("LOCAL-AWS-IAM-AUDIT", "CONSOLE_USER_NO_MFA"), pairs)
        self.assertIn(("SOC2-TSC-2017", "CC6.1"), pairs)
        self.assertIn(("NIST-800-53-r5", "IA-2(1)"), pairs)
        self.assertIn(("LOCAL-RUNBOOK", "1"), pairs)
        self.assertTrue(all(e["status"] == "fail" for e in bob["evaluations"]))

    def test_root_resource_type(self):
        root = next(d for d in self.docs if d["resource"]["id"] == "<root_account>")
        self.assertEqual(root["resource"]["type"], "aws_iam_root")

    def test_manifest_includes_output(self):
        manifest = (self.run_dir / "manifest-sha256.txt").read_text()
        self.assertIn("grc-findings.jsonl", manifest)


class ProwlerConversion(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.run_dir = Path(self.tmp.name) / "prowler-scan_aws_20261201T000000Z"
        shutil.copytree(TOOLKIT / "prowler-scan" / "tests" / "fixtures" / "prowler", self.run_dir / "prowler")
        self.out, _ = conv.convert(self.run_dir)
        self.docs = read_jsonl(self.out)

    def tearDown(self):
        self.tmp.cleanup()

    def test_schema_valid(self):
        validate_all(self, self.docs)

    def test_statuses(self):
        by_id = {d["resource"]["id"]: d for d in self.docs}
        root = by_id["arn:aws:iam::123456789012:root"]
        statuses = {(e["control_framework"], e["control_id"], e["status"]) for e in root["evaluations"]}
        self.assertIn(("PROWLER", "iam_root_mfa_enabled", "fail"), statuses)
        self.assertIn(("PROWLER", "iam_no_root_access_key", "pass"), statuses)
        muted = by_id["arn:aws:iam::123456789012:user/old-svc"]["evaluations"][0]
        self.assertEqual(muted["status"], "skipped")
        self.assertIn("Muted", muted["message"])

    def test_one_status_per_control_worst_wins(self):
        root = next(d for d in self.docs if d["resource"]["id"] == "arn:aws:iam::123456789012:root")
        keys = [(e["control_framework"], e["control_id"]) for e in root["evaluations"]]
        self.assertEqual(len(keys), len(set(keys)))
        cc61 = next(e for e in root["evaluations"] if e["control_id"] == "CC6.1")
        self.assertEqual(cc61["status"], "fail")  # root MFA fail beats root keys pass
        self.assertEqual(cc61["severity"], "critical")

    def test_unmapped_check_keeps_prowler_id_only(self):
        bucket = next(d for d in self.docs if d["resource"]["id"] == "arn:aws:s3:::example-synthetic-bucket")
        self.assertEqual({e["control_framework"] for e in bucket["evaluations"]}, {"PROWLER"})

    def test_pass_severity_is_info(self):
        for d in self.docs:
            for e in d["evaluations"]:
                if e["status"] != "fail":
                    self.assertEqual(e["severity"], "info")


class GuardTests(unittest.TestCase):
    def test_rejects_toolkit_folder(self):
        with self.assertRaises(conv.PathError):
            conv.check_run_dir(str(TOOLKIT / "grc-findings"))

    def test_rejects_git_tree(self):
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / ".git").mkdir()
            run = Path(tmp) / "run"
            run.mkdir()
            with self.assertRaises(conv.PathError):
                conv.check_run_dir(str(run), toolkit_root=Path(tmp) / "toolkit")

    def test_unknown_folder(self):
        with tempfile.TemporaryDirectory() as tmp:
            with self.assertRaises(conv.PathError):
                conv.detect_kind(Path(tmp))

    def test_schema_copy_is_unmodified(self):
        import hashlib
        digest = hashlib.sha256((HERE.parent / "schema" / "finding.schema.json").read_bytes()).hexdigest()
        self.assertEqual(digest, "d5f22ac288788f47bf5e6038301040011beaf6290ddabed02d58a1fa52d96a1e")


if __name__ == "__main__":
    unittest.main()
