"""Tests for shadow_api_discovery.py. Synthetic logs and code only.

Run from the api-inventory folder:
    python -m unittest discover -s tests -v

Fake AI keys are assembled at run time in a temp folder, so no key-shaped
string is committed to the repo (secret scanners stay quiet).
"""

import csv
import gzip
import importlib.util
import json
import shutil
import sys
import tempfile
import unittest
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import api_inventory as inv  # noqa: E402
import shadow_api_discovery as sad  # noqa: E402

FIX = HERE / "fixtures"
HAS_YAML = importlib.util.find_spec("yaml") is not None


def read_csv(path):
    with open(path, newline="", encoding="utf-8") as fh:
        return list(csv.DictReader(fh))


class NormalizeTests(unittest.TestCase):
    def test_ids_and_query_dropped(self):
        self.assertEqual(sad.normalize_path("/users/123/orders/550e8400-e29b-41d4-a716-446655440000?x=1"),
                         "/users/{id}/orders/{uuid}")
        self.assertEqual(sad.normalize_path("/files/0123456789abcdef0123"), "/files/{hex}")
        self.assertEqual(sad.normalize_path("/u/someone@example.com"), "/u/{email}")
        self.assertEqual(sad.normalize_path("/reset/aB3dE5fG7hJ9kL1mN3pQ5rS7"), "/reset/{token}")
        self.assertEqual(sad.normalize_path("/api/v1/health-check"), "/api/v1/health-check")

    def test_template_forms(self):
        for t in ("/users/{id}", "/users/:id", "/users/<int:id>"):
            self.assertTrue(sad.template_to_regex(t).match("/users/{id}"), t)
            self.assertEqual(sad.canonical_template(t), "/users/{p}")

    def test_server_prefix(self):
        spec = sad.SpecIndex([("GET", "/orders/{orderId}", "s.json", "https://x.example.com/prod")])
        self.assertEqual(spec.match("GET", "/prod/orders/{id}"), "/orders/{orderId}")
        self.assertEqual(spec.match("GET", "/orders/{id}"), "/orders/{orderId}")
        self.assertIsNone(spec.match("DELETE", "/orders/{id}"))


class AccessLogTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        rows = inv.build_rows(json.loads((FIX / "aws.json").read_text()), json.loads((FIX / "azure.json").read_text()))
        spec_rows = inv.discover_specs(FIX / "specs")
        from datetime import datetime, timezone
        cls.inv_run, _ = inv.write_outputs(Path(cls.tmp.name), None, None, rows, spec_rows,
                                           datetime(2026, 12, 1, tzinfo=timezone.utc), {})
        # one gzip copy to prove .gz support
        logs = Path(cls.tmp.name) / "logs"
        shutil.copytree(FIX / "logs", logs)
        with open(logs / "apigw.jsonl", "rb") as src, gzip.open(logs / "apigw.jsonl.gz", "wb") as dst:
            dst.write(src.read())
        (logs / "apigw.jsonl").unlink()
        spec = sad.SpecIndex(sad.load_spec_ops(None, cls.inv_run))
        cls.rows, cls.seen = sad.analyze_access(sad.parse_access_logs([logs]), sad.load_known_hosts(cls.inv_run), spec)
        cls.by = {(r["host"], r["method"], r["path_pattern"]): r for r in cls.rows}

    @classmethod
    def tearDownClass(cls):
        cls.tmp.cleanup()

    def test_unknown_host(self):
        r = self.by[("staging-api.example.com", "GET", "/v2/beta/export")]
        self.assertEqual(r["classification"], "UNKNOWN_HOST")

    @unittest.skipUnless(HAS_YAML, "PyYAML not installed")
    def test_documented_and_undocumented(self):
        self.assertEqual(self.by[("shop.example.com", "GET", "/api/users/{id}")]["classification"], "documented")
        self.assertEqual(self.by[("shop.example.com", "GET", "/api/users/{id}")]["hits"], 2)
        self.assertEqual(self.by[("shop.example.com", "POST", "/api/internal/debug/dump")]["classification"],
                         "UNDOCUMENTED_ENDPOINT")
        self.assertEqual(self.by[("a1b2c3d4e5.execute-api.us-east-1.amazonaws.com", "PUT", "/orders/{id}/refund")]
                         ["classification"], "UNDOCUMENTED_ENDPOINT")
        self.assertEqual(self.by[("a1b2c3d4e5.execute-api.us-east-1.amazonaws.com", "GET", "/prod/orders/{id}")]
                         ["classification"], "documented")

    def test_probe_noise_marked(self):
        r = self.by[("shop.example.com", "GET", "/wp-admin/setup.php")]
        self.assertIn("likely probing", r["classification"])

    def test_no_query_strings_or_client_ips_kept(self):
        blob = json.dumps(self.rows)
        for leaked in ("SHOULD_NOT_APPEAR", "SECRET", "NOPE", "192.0.2.10", "203.0.113.5"):
            self.assertNotIn(leaked, blob)

    def test_all_four_formats_parsed(self):
        sources = set(" ".join(r["sources"] for r in self.rows).split())
        self.assertEqual(sources, {"alb.log", "cloudfront.log", "apigw.jsonl.gz", "afd.jsonl"})


class EgressTests(unittest.TestCase):
    def test_ai_domains(self):
        rows = sad.analyze_egress([FIX / "egress"])
        by = {r["domain"]: r for r in rows}
        self.assertEqual(by["api.openai.com"]["hits"], 2)
        self.assertEqual(by["myorg-eastus.openai.azure.com"]["service"], "Azure OpenAI")
        self.assertEqual(by["bedrock-runtime.us-east-1.amazonaws.com"]["service"], "AWS Bedrock")
        self.assertEqual(by["chatgpt.com"]["kind"], "app")
        self.assertNotIn("notopenai.com", by)
        self.assertNotIn("www.example.com", by)


class CodeScanTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        root = Path(self.tmp.name) / "src"
        (root / "node_modules" / "lib").mkdir(parents=True)
        self.fake_key = "sk-" + "ant-" + "api03-" + "Q" * 40          # assembled at run time
        self.fake_google = "AI" + "za" + "S" * 35
        (root / "server.js").write_text(
            "const express = require('express');\nconst OpenAI = require('openai');\n"
            "app.get('/api/users/:userId', h);\nrouter.post('/api/internal/debug/dump', h);\n", encoding="utf-8")
        (root / "app.py").write_text(
            "from anthropic import Anthropic\n"
            "@app.route('/api/users', methods=['GET'])\ndef u(): pass\n"
            "@router.delete('/api/users/{user_id}')\ndef d(): pass\n", encoding="utf-8")
        (root / ".env.local").write_text(f"ANTHROPIC_API_KEY={self.fake_key}\nGOOGLE_KEY={self.fake_google}\n",
                                         encoding="utf-8")
        (root / "node_modules" / "lib" / "x.js").write_text("app.get('/ignored', h)\n", encoding="utf-8")
        spec = sad.SpecIndex([("GET", "/users/{userId}", "users.yaml", "https://shop.example.com/api"),
                              ("GET", "/users", "users.yaml", "https://shop.example.com/api"),
                              ("GET", "/api/users/{userId}", "users.yaml", ""),
                              ("GET", "/api/users", "users.yaml", "")])
        self.rows = sad.scan_code(root, spec)

    def tearDown(self):
        self.tmp.cleanup()

    def test_keys_reported_without_value(self):
        keys = [r for r in self.rows if r["kind"] == "ai_key"]
        self.assertEqual({r["detail"] for r in keys}, {"anthropic_api_key", "google_api_key"})
        self.assertTrue(all(len(r["fingerprint_sha256_8"]) == 8 for r in keys))
        blob = json.dumps(self.rows)
        self.assertNotIn(self.fake_key, blob)
        self.assertNotIn(self.fake_google, blob)
        self.assertNotIn("Q" * 20, blob)

    def test_sdks(self):
        self.assertEqual({r["detail"] for r in self.rows if r["kind"] == "ai_sdk"}, {"openai_sdk", "anthropic_sdk"})

    def test_routes_and_spec_comparison(self):
        routes = {r["detail"]: r["documented_in_spec"] for r in self.rows if r["kind"] == "route"}
        self.assertEqual(routes["express GET /api/users/:userId"], "yes")
        self.assertEqual(routes["express POST /api/internal/debug/dump"], "no")
        self.assertEqual(routes["flask GET /api/users"], "yes")
        self.assertEqual(routes["fastapi DELETE /api/users/{user_id}"], "no")
        self.assertNotIn("express GET /ignored", routes)


class MainTests(unittest.TestCase):
    def test_guard_and_requires_input(self):
        self.assertEqual(sad.main(["--output-path", str(sad.TOOLKIT_ROOT / "o"), "--egress-logs", str(FIX / "egress")]), 2)
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(sad.main(["--output-path", tmp]), 2)
            self.assertEqual(list(Path(tmp).iterdir()), [])

    def test_end_to_end(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc = sad.main(["--output-path", tmp, "--access-logs", str(FIX / "logs"), "--spec-folder", str(FIX / "specs"),
                           "--egress-logs", str(FIX / "egress")])
            self.assertEqual(rc, 0)
            run = next(Path(tmp).iterdir())
            for f in ("observed-endpoints.csv", "documented-not-observed.csv", "ai-egress.csv", "summary.json",
                      "manifest-sha256.txt"):
                self.assertTrue((run / f).is_file(), f)
            unseen = read_csv(run / "documented-not-observed.csv")
            self.assertEqual(len(unseen), len({(r["method"], r["path"]) for r in unseen}))


if __name__ == "__main__":
    unittest.main()
