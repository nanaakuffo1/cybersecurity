"""Tests for api_inventory.py. Synthetic data and botocore stubs only; no cloud calls.

Run from the api-inventory folder:
    python -m unittest discover -s tests -v
"""

import csv
import importlib.util
import json
import sys
import tempfile
import unittest
from datetime import datetime
from pathlib import Path
from types import SimpleNamespace

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

import api_inventory as inv  # noqa: E402

FIX = HERE / "fixtures"
HAS_BOTO = importlib.util.find_spec("boto3") is not None
FAKE_SECRET = "synthetic-secret-value-do-not-store"


def load(name):
    return json.loads((FIX / name).read_text(encoding="utf-8"))


class RowTests(unittest.TestCase):
    def setUp(self):
        self.rows = inv.build_rows(load("aws.json"), load("azure.json"))
        self.by = {(r["service"], r["name"]): r for r in self.rows}

    def test_counts(self):
        self.assertEqual(len(self.rows), 11)

    def test_flags(self):
        self.assertEqual(self.by[("apigateway-rest", "orders-api")]["flags"], "PUBLIC_UNAUTHENTICATED NO_WAF")
        self.assertEqual(self.by[("apigateway-rest", "internal-admin")]["flags"], "")  # private: no WAF flag
        self.assertIn("PUBLIC_UNAUTHENTICATED", self.by[("lambda-url", "report-export")]["flags"])
        self.assertIn("HTTP_ALLOWED", self.by[("alb", "web-alb")]["flags"])
        self.assertNotIn("PUBLIC_UNAUTHENTICATED", self.by[("alb", "web-alb")]["flags"])  # auth not visible at ALB
        self.assertEqual(self.by[("apim", "legacy")]["auth"], "none at gateway")
        self.assertIn("PUBLIC_UNAUTHENTICATED", self.by[("apim", "legacy")]["flags"])
        self.assertIn("HTTP_ALLOWED", self.by[("app-service", "hr-portal")]["flags"])
        self.assertIn("NO_WAF", self.by[("front-door", "edge-afd")]["flags"])

    def test_endpoints(self):
        self.assertEqual(self.by[("apim", "partners")]["endpoint"], "https://contoso-apim.azure-api.net/partners")
        self.assertIn("shop.example.com", self.by[("cloudfront", "E1EXAMPLE")]["endpoint"])


class SpecTests(unittest.TestCase):
    def test_discovers_json_and_yaml_and_skips_non_specs(self):
        rows = inv.discover_specs(FIX / "specs")
        files = {r["spec_file"] for r in rows}
        self.assertEqual(files, {"orders-api.json", "users-api.yaml"})  # package.json is not a spec
        if importlib.util.find_spec("yaml"):
            ops = {(r["method"], r["path"], r["security"]) for r in rows}
            self.assertIn(("POST", "/users/{userId}/export", "none declared"), ops)
            self.assertIn(("GET", "/orders", "declared"), ops)       # global security
            self.assertIn(("GET", "/health", "none declared"), ops)  # explicit empty override


class OutputTests(unittest.TestCase):
    def test_guard(self):
        self.assertEqual(inv.main(["--output-path", str(inv.TOOLKIT_ROOT / "x"), "--offline-input", str(FIX)]), 2)
        with tempfile.TemporaryDirectory() as tmp:
            (Path(tmp) / ".git").mkdir()
            with self.assertRaises(inv.OutputPathError):
                inv.resolve_output_dir(str(Path(tmp) / "o"), toolkit_root=Path(tmp) / "t")

    def test_requires_a_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            self.assertEqual(inv.main(["--output-path", tmp]), 2)

    def test_offline_run(self):
        with tempfile.TemporaryDirectory() as tmp:
            rc = inv.main(["--output-path", tmp, "--offline-input", str(FIX), "--spec-folder", str(FIX / "specs")])
            self.assertEqual(rc, 0)
            run = next(Path(tmp).iterdir())
            for f in ("api-inventory.csv", "openapi-operations.csv", "summary.json", "manifest-sha256.txt",
                      "collected/aws.json", "collected/azure.json"):
                self.assertTrue((run / f).is_file(), f)
            s = json.loads((run / "summary.json").read_text())
            self.assertEqual(s["entry_points"], 11)


@unittest.skipUnless(HAS_BOTO, "boto3 not installed")
class StubbedCollectorTests(unittest.TestCase):
    """botocore Stubber validates every request against the real AWS API model."""

    def client(self, svc):
        import boto3
        return boto3.client(svc, region_name="us-east-1", aws_access_key_id="x", aws_secret_access_key="x")

    def test_rest_api_collector_drops_stage_variables(self):
        from botocore.stub import Stubber
        c = self.client("apigateway")
        with Stubber(c) as st:
            st.add_response("get_rest_apis", {"items": [{"id": "abc123", "name": "orders",
                                                         "endpointConfiguration": {"types": ["REGIONAL"]}}]})
            st.add_response("get_stages", {"item": [{"stageName": "prod", "variables": {"dbPassword": FAKE_SECRET},
                                                     "methodSettings": {"*/*": {"loggingLevel": "ERROR"}},
                                                     "webAclArn": "arn:aws:wafv2:us-east-1:123456789012:regional/webacl/x/y"}]},
                            {"restApiId": "abc123"})
            st.add_response("get_resources", {"items": [
                {"id": "r1", "path": "/orders", "resourceMethods": {
                    "GET": {"authorizationType": "NONE", "apiKeyRequired": False},
                    "POST": {"authorizationType": "COGNITO_USER_POOLS"},
                    "OPTIONS": {"authorizationType": "NONE"}}}]},
                {"restApiId": "abc123", "embed": ["methods"]})
            out = inv.collect_rest_apis(c)
        self.assertEqual(out[0]["unauthenticated_methods"], 1)
        self.assertTrue(out[0]["stages"][0]["waf"])
        self.assertTrue(out[0]["stages"][0]["execution_logging"])
        self.assertNotIn(FAKE_SECRET, json.dumps(out))

    def test_http_api_collector(self):
        from botocore.stub import Stubber
        c = self.client("apigatewayv2")
        with Stubber(c) as st:
            st.add_response("get_apis", {"Items": [{"ApiId": "h1", "Name": "m", "ProtocolType": "HTTP",
                                                    "RouteSelectionExpression": "$request.method $request.path",
                                                    "ApiEndpoint": "https://h1.execute-api.us-east-1.amazonaws.com"}]})
            st.add_response("get_routes", {"Items": [{"RouteKey": "GET /a", "AuthorizationType": "NONE"},
                                                     {"RouteKey": "GET /b", "AuthorizationType": "JWT"}]},
                            {"ApiId": "h1"})
            st.add_response("get_stages", {"Items": [{"StageName": "$default",
                                                      "StageVariables": {"k": FAKE_SECRET}}]}, {"ApiId": "h1"})
            out = inv.collect_http_apis(c)
        self.assertEqual(out[0]["unauthenticated_routes"], 1)
        self.assertFalse(out[0]["access_logging"])
        self.assertNotIn(FAKE_SECRET, json.dumps(out))

    def test_lambda_url_collector_drops_environment(self):
        from botocore.stub import Stubber
        c = self.client("lambda")
        with Stubber(c) as st:
            st.add_response("list_functions", {"Functions": [{"FunctionName": "export",
                                                              "Environment": {"Variables": {"API_KEY": FAKE_SECRET}}}]})
            st.add_response("list_function_url_configs", {"FunctionUrlConfigs": [{
                "FunctionUrl": "https://abcdefgh.lambda-url.us-east-1.on.aws/",
                "FunctionArn": "arn:aws:lambda:us-east-1:123456789012:function:export",
                "AuthType": "NONE", "CreationTime": "2026-01-01T00:00:00Z",
                "LastModifiedTime": "2026-01-01T00:00:00Z"}]}, {"FunctionName": "export"})
            out = inv.collect_lambda_urls(c)
        self.assertEqual(out, [{"function": "export", "url": "https://abcdefgh.lambda-url.us-east-1.on.aws/",
                                "auth_type": "NONE"}])

    def test_alb_collector(self):
        from botocore.stub import Stubber
        arn = "arn:aws:elasticloadbalancing:us-east-1:123456789012:loadbalancer/app/web/abc"
        c, w = self.client("elbv2"), self.client("wafv2")
        with Stubber(c) as st, Stubber(w) as sw:
            st.add_response("describe_load_balancers", {"LoadBalancers": [
                {"LoadBalancerArn": arn, "LoadBalancerName": "web", "Type": "application",
                 "Scheme": "internet-facing", "DNSName": "web.elb.amazonaws.com"},
                {"LoadBalancerArn": arn + "n", "LoadBalancerName": "nlb", "Type": "network"}]})
            st.add_response("describe_listeners", {"Listeners": [
                {"Protocol": "HTTP", "Port": 80, "DefaultActions": [{"Type": "redirect"}]},
                {"Protocol": "HTTPS", "Port": 443, "DefaultActions": [{"Type": "authenticate-oidc"}, {"Type": "forward"}]}]},
                {"LoadBalancerArn": arn})
            st.add_response("describe_load_balancer_attributes",
                            {"Attributes": [{"Key": "access_logs.s3.enabled", "Value": "false"}]}, {"LoadBalancerArn": arn})
            sw.add_response("get_web_acl_for_resource", {}, {"ResourceArn": arn})
            out = inv.collect_albs(c, w)
        self.assertEqual(len(out), 1)
        self.assertFalse(out[0]["waf"])
        self.assertFalse(out[0]["access_logs"])
        self.assertTrue(out[0]["listeners"][0]["redirect"])
        self.assertTrue(out[0]["listeners"][1]["alb_auth"])

    def test_cloudfront_collector_drops_origin_headers(self):
        from botocore.stub import Stubber
        c = self.client("cloudfront")
        summary = {"Id": "E1", "ARN": "arn:aws:cloudfront::123456789012:distribution/E1", "Status": "Deployed",
                   "LastModifiedTime": datetime(2026, 1, 1), "DomainName": "d1.cloudfront.net",
                   "Aliases": {"Quantity": 0},
                   "Origins": {"Quantity": 1, "Items": [{"Id": "o", "DomainName": "origin.example.com",
                                                         "CustomHeaders": {"Quantity": 1, "Items": [
                                                             {"HeaderName": "x-secret", "HeaderValue": FAKE_SECRET}]}}]},
                   "DefaultCacheBehavior": {"TargetOriginId": "o", "ViewerProtocolPolicy": "allow-all"},
                   "CacheBehaviors": {"Quantity": 0}, "CustomErrorResponses": {"Quantity": 0}, "Comment": "",
                   "PriceClass": "PriceClass_All", "Enabled": True,
                   "ViewerCertificate": {}, "Restrictions": {"GeoRestriction": {"RestrictionType": "none", "Quantity": 0}},
                   "WebACLId": "", "HttpVersion": "http2", "IsIPV6Enabled": True, "Staging": False}
        with Stubber(c) as st:
            st.add_response("list_distributions", {"DistributionList": {"Marker": "", "MaxItems": 100,
                                                                        "IsTruncated": False, "Quantity": 1,
                                                                        "Items": [summary]}})
            st.add_response("get_distribution_config", {"DistributionConfig": {
                "CallerReference": "r",
                "Origins": {"Quantity": 1, "Items": [{"Id": "o", "DomainName": "origin.example.com"}]}, "Comment": "", "Enabled": True,
                "DefaultCacheBehavior": {"TargetOriginId": "o", "ViewerProtocolPolicy": "allow-all"},
                "Logging": {"Enabled": False, "IncludeCookies": False, "Bucket": "", "Prefix": ""}}}, {"Id": "E1"})
            out = inv.collect_cloudfront_distributions(c)
        self.assertEqual(out[0]["viewer_protocol"], "allow-all")
        self.assertFalse(out[0]["logging"])
        self.assertNotIn(FAKE_SECRET, json.dumps(out))


class AzureCollectorTests(unittest.TestCase):
    def test_fake_az_runner_and_read_only_commands(self):
        calls = []
        responses = {
            ("account", "show"): {"id": "sub-1"},
            ("apim", "list"): [{"name": "apim1", "resourceGroup": "rg", "gatewayUrl": "https://apim1.azure-api.net",
                                "virtualNetworkType": "Internal"}],
            ("apim", "api"): [{"name": "a", "path": "a", "protocols": ["https"], "subscriptionRequired": True}],
            ("webapp", "list"): [{"name": "w", "kind": "functionapp", "defaultHostName": "w.azurewebsites.net",
                                  "httpsOnly": True, "siteConfig": {"appSettings": [{"value": FAKE_SECRET}]}}],
            ("afd", "profile"): [{"name": "p", "resourceGroup": "rg"}],
            ("afd", "endpoint"): [{"hostName": "p-x.azurefd.net"}],
            ("afd", "security-policy"): [{"name": "waf"}],
        }

        def fake(args):
            calls.append(args)
            return responses[(args[0], args[1])]

        data = inv.collect_azure(az=fake)
        self.assertEqual(data["subscription"], "sub-1")
        self.assertEqual(data["frontdoor"][0]["waf_policies"], 1)
        self.assertNotIn(FAKE_SECRET, json.dumps(data))
        for args in calls:
            self.assertTrue({"list", "show"} & set(args), args)
            self.assertFalse({"create", "update", "delete", "set", "add", "remove"} & set(args), args)
        rows = inv.build_rows(None, data)
        self.assertEqual({r["exposure"] for r in rows if r["service"] == "apim"}, {"private"})

    def test_az_failure_is_recorded_not_fatal(self):
        def fake(args):
            if args[0] == "account":
                return {"id": "sub-1"}
            raise RuntimeError("az apim list failed: AuthorizationFailed")
        data = inv.collect_azure(az=fake)
        self.assertEqual(len(data["errors"]), 3)

    def test_run_az_builds_json_command(self):
        seen = {}

        def runner(cmd, **kw):
            seen["cmd"] = cmd
            return SimpleNamespace(returncode=0, stdout='{"id": "s"}', stderr="")
        self.assertEqual(inv.run_az(["account", "show"], runner=runner), {"id": "s"})
        self.assertEqual(seen["cmd"][1:], ["account", "show", "--output", "json", "--only-show-errors"])


if __name__ == "__main__":
    unittest.main()
