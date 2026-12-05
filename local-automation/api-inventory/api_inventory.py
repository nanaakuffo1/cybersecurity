#!/usr/bin/env python3
"""Read-only API inventory for AWS and Azure, plus OpenAPI spec discovery.

Lists every API entry point the cloud control plane knows about and flags
cheap-to-see risks (public with no auth, no WAF, no logging, HTTP allowed):

  AWS:   API Gateway REST and HTTP/WebSocket APIs, AppSync GraphQL APIs,
         Application Load Balancers, Lambda function URLs, CloudFront
  Azure: API Management APIs, App Service and Function apps, Front Door
         (Standard/Premium) endpoints, via the Azure CLI (`az`)
  Specs: OpenAPI / Swagger files found under --spec-folder

Only list/get/describe calls. Raw API responses are never saved: each record is
reduced to an allowlist of fields, so stage variables, Lambda environment
variables, CloudFront origin headers, and app settings (which can hold secrets)
never reach the output.

All output goes to --output-path, outside this toolkit and any git working tree.
"""

from __future__ import annotations

import argparse
import csv
import hashlib
import json
import re
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

TOOL_NAME = "api-inventory"
TOOL_VERSION = "0.1.0"
TOOLKIT_ROOT = Path(__file__).resolve().parent.parent

INVENTORY_FIELDS = ["provider", "service", "account", "region", "name", "id", "endpoint", "exposure",
                    "protocol", "auth", "unauthenticated_routes", "waf", "logging", "transport", "flags", "notes"]
SPEC_FIELDS = ["spec_file", "title", "version", "servers", "method", "path", "operation_id", "security"]
HTTP_METHODS = {"get", "put", "post", "delete", "options", "head", "patch", "trace"}


class OutputPathError(ValueError):
    pass


def _is_within(child: Path, parent: Path) -> bool:
    try:
        child.relative_to(parent)
        return True
    except ValueError:
        return False


def resolve_output_dir(output_path: str, toolkit_root: Path = TOOLKIT_ROOT) -> Path:
    if not output_path or not str(output_path).strip():
        raise OutputPathError("--output-path is required.")
    out = Path(output_path).expanduser().resolve()
    if _is_within(out, toolkit_root.resolve()):
        raise OutputPathError(f"Output path {out} is inside the toolkit folder {toolkit_root.resolve()}.")
    for candidate in [out, *out.parents]:
        if (candidate / ".git").exists():
            raise OutputPathError(f"Output path {out} is inside a git working tree ({candidate}).")
    return out


# --------------------------------------------------------------------------
# AWS collection (read-only). Each collector returns sanitized dicts.
# --------------------------------------------------------------------------

def _paginate(client, op, key, **kw):
    if client.can_paginate(op):
        for page in client.get_paginator(op).paginate(**kw):
            yield from page.get(key, [])
    else:
        yield from getattr(client, op)(**kw).get(key, [])


def _waf_for(waf, arn):
    if waf is None or not arn:
        return None
    try:
        return bool(waf.get_web_acl_for_resource(ResourceArn=arn).get("WebACL"))
    except Exception:  # noqa: BLE001  permission or unsupported resource: unknown, not false
        return None


def collect_rest_apis(apigw):
    out = []
    for api in _paginate(apigw, "get_rest_apis", "items"):
        stages = apigw.get_stages(restApiId=api["id"]).get("item", [])
        no_auth = 0
        for res in _paginate(apigw, "get_resources", "items", restApiId=api["id"], embed=["methods"]):
            for method, m in (res.get("resourceMethods") or {}).items():
                if method != "OPTIONS" and m.get("authorizationType", "NONE") == "NONE" and not m.get("apiKeyRequired"):
                    no_auth += 1
        out.append({
            "id": api["id"], "name": api.get("name", ""),
            "endpoint_types": (api.get("endpointConfiguration") or {}).get("types", []),
            "disable_execute_api_endpoint": bool(api.get("disableExecuteApiEndpoint")),
            "has_resource_policy": bool(api.get("policy")),
            "unauthenticated_methods": no_auth,
            "stages": [{
                "name": s.get("stageName"),
                "execution_logging": any((ms or {}).get("loggingLevel", "OFF") != "OFF"
                                         for ms in (s.get("methodSettings") or {}).values()),
                "access_logging": bool((s.get("accessLogSettings") or {}).get("destinationArn")),
                "waf": bool(s.get("webAclArn")),
                "client_cert": bool(s.get("clientCertificateId")),
            } for s in stages],
        })
    return out


def collect_http_apis(apigw2):
    out = []
    for api in _paginate(apigw2, "get_apis", "Items"):
        routes = list(_paginate(apigw2, "get_routes", "Items", ApiId=api["ApiId"]))
        stages = list(_paginate(apigw2, "get_stages", "Items", ApiId=api["ApiId"]))
        out.append({
            "id": api["ApiId"], "name": api.get("Name", ""), "protocol": api.get("ProtocolType", ""),
            "endpoint": api.get("ApiEndpoint", ""),
            "disable_execute_api_endpoint": bool(api.get("DisableExecuteApiEndpoint")),
            "routes": len(routes),
            "unauthenticated_routes": sum(1 for r in routes if r.get("AuthorizationType", "NONE") == "NONE"
                                          and not r.get("ApiKeyRequired")),
            "access_logging": any(bool((s.get("AccessLogSettings") or {}).get("DestinationArn")) for s in stages),
        })
    return out


def collect_appsync(appsync):
    return [{
        "id": a.get("apiId"), "name": a.get("name", ""), "arn": a.get("arn", ""),
        "endpoint": (a.get("uris") or {}).get("GRAPHQL", ""),
        "auth": [a.get("authenticationType", "")] + [p.get("authenticationType", "")
                                                       for p in a.get("additionalAuthenticationProviders") or []],
        "visibility": a.get("visibility", "GLOBAL"),
        "logging": (a.get("logConfig") or {}).get("fieldLogLevel", "NONE") != "NONE",
        "waf": bool(a.get("wafWebAclArn")),
    } for a in _paginate(appsync, "list_graphql_apis", "graphqlApis")]


def collect_albs(elbv2, waf):
    out = []
    for lb in _paginate(elbv2, "describe_load_balancers", "LoadBalancers"):
        if lb.get("Type") != "application":
            continue
        listeners = []
        for li in _paginate(elbv2, "describe_listeners", "Listeners", LoadBalancerArn=lb["LoadBalancerArn"]):
            actions = [a.get("Type") for a in li.get("DefaultActions", [])]
            listeners.append({"protocol": li.get("Protocol"), "port": li.get("Port"),
                              "redirect": "redirect" in actions,
                              "alb_auth": any(a in ("authenticate-oidc", "authenticate-cognito") for a in actions)})
        attrs = {a["Key"]: a["Value"] for a in
                 elbv2.describe_load_balancer_attributes(LoadBalancerArn=lb["LoadBalancerArn"]).get("Attributes", [])}
        out.append({"name": lb.get("LoadBalancerName"), "arn": lb["LoadBalancerArn"], "dns": lb.get("DNSName"),
                    "scheme": lb.get("Scheme"), "listeners": listeners,
                    "access_logs": attrs.get("access_logs.s3.enabled") == "true",
                    "waf": _waf_for(waf, lb["LoadBalancerArn"])})
    return out


def collect_lambda_urls(lam):
    out = []
    for fn in _paginate(lam, "list_functions", "Functions"):
        # Only the name is used. Environment variables are never read into the output.
        for cfg in _paginate(lam, "list_function_url_configs", "FunctionUrlConfigs", FunctionName=fn["FunctionName"]):
            out.append({"function": fn["FunctionName"], "url": cfg.get("FunctionUrl", ""),
                        "auth_type": cfg.get("AuthType", "")})
    return out


def _cloudfront_items(cf):
    if cf.can_paginate("list_distributions"):
        for page in cf.get_paginator("list_distributions").paginate():
            yield from (page.get("DistributionList") or {}).get("Items", []) or []


def collect_cloudfront_distributions(cf):
    out = []
    for d in _cloudfront_items(cf):
        cfg = cf.get_distribution_config(Id=d["Id"]).get("DistributionConfig", {})
        out.append({
            "id": d["Id"], "domain": d.get("DomainName", ""),
            "aliases": (d.get("Aliases") or {}).get("Items", []) or [],
            "origins": [o.get("DomainName", "") for o in (d.get("Origins") or {}).get("Items", []) or []],
            "viewer_protocol": (d.get("DefaultCacheBehavior") or {}).get("ViewerProtocolPolicy", ""),
            "waf": bool(d.get("WebACLId")),
            "logging": bool((cfg.get("Logging") or {}).get("Enabled")),
            "enabled": bool(d.get("Enabled")),
        })
    return out


def collect_aws(profile=None, regions=None, all_regions=False):
    try:
        import boto3
    except ImportError:
        sys.exit("boto3 is not installed. Run: python -m pip install --user boto3")
    session = boto3.Session(profile_name=profile)
    account = session.client("sts").get_caller_identity().get("Account", "")
    if all_regions:
        regions = [r["RegionName"] for r in session.client("ec2", region_name=session.region_name or "us-east-1")
                   .describe_regions().get("Regions", [])]
    regions = regions or [session.region_name or "us-east-1"]
    data = {"account": account, "regions": {}, "cloudfront": []}
    for region in regions:
        c = lambda svc: session.client(svc, region_name=region)  # noqa: E731
        waf = c("wafv2")
        data["regions"][region] = {
            "rest_apis": collect_rest_apis(c("apigateway")),
            "http_apis": collect_http_apis(c("apigatewayv2")),
            "appsync": collect_appsync(c("appsync")),
            "albs": collect_albs(c("elbv2"), waf),
            "lambda_urls": collect_lambda_urls(c("lambda")),
        }
    data["cloudfront"] = collect_cloudfront_distributions(session.client("cloudfront", region_name="us-east-1"))
    return data


# --------------------------------------------------------------------------
# Azure collection via the Azure CLI (read-only list/show commands only)
# --------------------------------------------------------------------------

def run_az(args, runner=subprocess.run):
    az = shutil.which("az") or "az"
    proc = runner([az, *args, "--output", "json", "--only-show-errors"], capture_output=True, text=True, timeout=300)
    if proc.returncode != 0:
        raise RuntimeError(f"az {' '.join(args)} failed: {proc.stderr.strip()[:300]}")
    return json.loads(proc.stdout or "null")


def collect_azure(subscription=None, az=run_az):
    sub = ["--subscription", subscription] if subscription else []
    account = az(["account", "show", *sub]) or {}
    data = {"subscription": account.get("id", subscription or ""), "apim": [], "webapps": [], "frontdoor": [],
            "errors": []}
    try:
        for s in az(["apim", "list", *sub]) or []:
            apis = az(["apim", "api", "list", "--resource-group", s["resourceGroup"],
                       "--service-name", s["name"], *sub]) or []
            data["apim"].append({
                "name": s["name"], "gateway_url": s.get("gatewayUrl", ""),
                "virtual_network_type": s.get("virtualNetworkType", "None"),
                "public_network_access": s.get("publicNetworkAccess", "Enabled"),
                "apis": [{"name": a.get("name", ""), "display_name": a.get("displayName", ""),
                          "path": a.get("path", ""), "protocols": a.get("protocols") or [],
                          "subscription_required": a.get("subscriptionRequired"),
                          "api_type": a.get("apiType") or "http"} for a in apis],
            })
    except RuntimeError as exc:
        data["errors"].append(str(exc))
    try:
        for w in az(["webapp", "list", *sub]) or []:
            data["webapps"].append({
                "name": w.get("name", ""), "kind": w.get("kind", ""), "host": w.get("defaultHostName", ""),
                "https_only": w.get("httpsOnly"), "public_network_access": w.get("publicNetworkAccess"),
                "client_cert": w.get("clientCertEnabled"),
            })
    except RuntimeError as exc:
        data["errors"].append(str(exc))
    try:
        for p in az(["afd", "profile", "list", *sub]) or []:
            rg = p.get("resourceGroup", "")
            endpoints = az(["afd", "endpoint", "list", "--resource-group", rg, "--profile-name", p["name"], *sub]) or []
            policies = az(["afd", "security-policy", "list", "--resource-group", rg, "--profile-name", p["name"], *sub]) or []
            data["frontdoor"].append({"profile": p["name"],
                                      "endpoints": [e.get("hostName", "") for e in endpoints],
                                      "waf_policies": len(policies)})
    except RuntimeError as exc:
        data["errors"].append(str(exc))
    return data


# --------------------------------------------------------------------------
# OpenAPI discovery (local files only)
# --------------------------------------------------------------------------

def _load_spec(path: Path):
    text = path.read_text(encoding="utf-8", errors="replace")
    if path.suffix.lower() == ".json":
        try:
            doc = json.loads(text)
        except json.JSONDecodeError:
            return None
    else:
        if not re.search(r"^(openapi|swagger)\s*:", text, re.M):
            return None
        try:
            import yaml  # optional dependency
        except ImportError:
            return {"__unparsed__": "PyYAML not installed; YAML spec listed but not parsed"}
        try:
            doc = yaml.safe_load(text)
        except yaml.YAMLError:
            return None
    if isinstance(doc, dict) and ("openapi" in doc or "swagger" in doc):
        return doc
    return None


def discover_specs(folder: Path) -> list[dict]:
    rows = []
    for path in sorted(folder.rglob("*")):
        if path.suffix.lower() not in (".json", ".yaml", ".yml") or not path.is_file():
            continue
        if any(part in (".git", "node_modules", ".venv") for part in path.parts):
            continue
        doc = _load_spec(path)
        if doc is None:
            continue
        rel = path.relative_to(folder).as_posix()
        if "__unparsed__" in doc:
            rows.append({"spec_file": rel, "title": "", "version": "", "servers": "", "method": "", "path": "",
                         "operation_id": "", "security": doc["__unparsed__"]})
            continue
        info = doc.get("info") or {}
        if "servers" in doc:
            servers = " ".join(s.get("url", "") for s in doc.get("servers") or [] if isinstance(s, dict))
        else:  # Swagger 2.0
            servers = f"{doc.get('host', '')}{doc.get('basePath', '')}"
        global_sec = bool(doc.get("security"))
        for p, item in (doc.get("paths") or {}).items():
            for method, op in (item or {}).items():
                if method.lower() not in HTTP_METHODS or not isinstance(op, dict):
                    continue
                sec = op.get("security", None)
                secured = bool(sec) if sec is not None else global_sec
                rows.append({"spec_file": rel, "title": info.get("title", ""), "version": info.get("version", ""),
                             "servers": servers, "method": method.upper(), "path": p,
                             "operation_id": op.get("operationId", ""),
                             "security": "declared" if secured else "none declared"})
    return rows


# --------------------------------------------------------------------------
# Normalize to one inventory row per API entry point
# --------------------------------------------------------------------------

def _yn(value):
    return "unknown" if value is None else ("yes" if value else "no")


def _row(**kw):
    row = {f: "" for f in INVENTORY_FIELDS}
    row.update({k: v for k, v in kw.items() if k in row})
    flags = []
    public = row["exposure"] == "public"
    if public and str(row["unauthenticated_routes"]) not in ("", "0") and row["auth"] != "app-level (not visible)":
        flags.append("PUBLIC_UNAUTHENTICATED")
    if public and row["waf"] == "no":
        flags.append("NO_WAF")
    if row["logging"] == "no":
        flags.append("NO_LOGGING")
    if "http-allowed" in row["transport"]:
        flags.append("HTTP_ALLOWED")
    row["flags"] = " ".join(flags)
    return row


def build_rows(aws=None, azure=None) -> list[dict]:
    rows = []
    if aws:
        acct = aws.get("account", "")
        for region, r in (aws.get("regions") or {}).items():
            for a in r.get("rest_apis", []):
                private = "PRIVATE" in a.get("endpoint_types", [])
                stages = a.get("stages", [])
                logging = None if not stages else any(s["execution_logging"] or s["access_logging"] for s in stages)
                rows.append(_row(provider="aws", service="apigateway-rest", account=acct, region=region,
                                 name=a["name"], id=a["id"],
                                 endpoint=f"https://{a['id']}.execute-api.{region}.amazonaws.com",
                                 exposure="private" if private else "public", protocol="REST",
                                 auth="per method", unauthenticated_routes=a.get("unauthenticated_methods", 0),
                                 waf=_yn(any(s["waf"] for s in stages)) if stages else "unknown",
                                 logging=_yn(logging), transport="https",
                                 notes=f"stages: {', '.join(s['name'] for s in stages) or 'none deployed'}"
                                       + ("; default endpoint disabled" if a.get("disable_execute_api_endpoint") else "")))
            for a in r.get("http_apis", []):
                rows.append(_row(provider="aws", service="apigateway-v2", account=acct, region=region,
                                 name=a["name"], id=a["id"], endpoint=a.get("endpoint", ""), exposure="public",
                                 protocol=a.get("protocol", ""), auth="per route",
                                 unauthenticated_routes=a.get("unauthenticated_routes", 0),
                                 waf="n/a", logging=_yn(a.get("access_logging")), transport="https",
                                 notes=f"{a.get('routes', 0)} routes; WAF not supported on HTTP APIs"))
            for a in r.get("appsync", []):
                rows.append(_row(provider="aws", service="appsync", account=acct, region=region, name=a["name"],
                                 id=a["id"], endpoint=a.get("endpoint", ""),
                                 exposure="private" if a.get("visibility") == "PRIVATE" else "public",
                                 protocol="GraphQL", auth="+".join(x for x in a.get("auth", []) if x),
                                 unauthenticated_routes=0, waf=_yn(a.get("waf")), logging=_yn(a.get("logging")),
                                 transport="https",
                                 notes="API_KEY auth only" if a.get("auth") == ["API_KEY"] else ""))
            for lb in r.get("albs", []):
                parts, http_open, alb_auth = [], False, False
                for li in lb.get("listeners", []):
                    parts.append(f"{li['protocol']}:{li['port']}{'->redirect' if li['redirect'] else ''}")
                    if li["protocol"] == "HTTP" and not li["redirect"]:
                        http_open = True
                    alb_auth = alb_auth or li["alb_auth"]
                rows.append(_row(provider="aws", service="alb", account=acct, region=region, name=lb["name"],
                                 id=lb["arn"], endpoint=lb.get("dns", ""),
                                 exposure="public" if lb.get("scheme") == "internet-facing" else "internal",
                                 protocol=" ".join(parts),
                                 auth="ALB OIDC/Cognito" if alb_auth else "app-level (not visible)",
                                 waf=_yn(lb.get("waf")), logging=_yn(lb.get("access_logs")),
                                 transport="https+http-allowed" if http_open else "https"))
            for u in r.get("lambda_urls", []):
                rows.append(_row(provider="aws", service="lambda-url", account=acct, region=region,
                                 name=u["function"], id=u["function"], endpoint=u.get("url", ""), exposure="public",
                                 protocol="HTTPS", auth=u.get("auth_type", ""),
                                 unauthenticated_routes=1 if u.get("auth_type") == "NONE" else 0,
                                 waf="n/a", logging="unknown", transport="https",
                                 notes="function URL bypasses API Gateway"))
        for d in aws.get("cloudfront", []):
            vp = d.get("viewer_protocol", "")
            rows.append(_row(provider="aws", service="cloudfront", account=acct, region="global", name=d["id"],
                             id=d["id"], endpoint=" ".join([d.get("domain", "")] + d.get("aliases", [])),
                             exposure="public", protocol="HTTPS", auth="app-level (not visible)",
                             waf=_yn(d.get("waf")), logging=_yn(d.get("logging")),
                             transport="https+http-allowed" if vp == "allow-all" else "https",
                             notes=f"origins: {', '.join(d.get('origins', []))}"
                                   + ("" if d.get("enabled", True) else "; disabled")))
    if azure:
        sub = azure.get("subscription", "")
        for s in azure.get("apim", []):
            private = s.get("virtual_network_type") == "Internal" or s.get("public_network_access") == "Disabled"
            for a in s.get("apis", []):
                req = a.get("subscription_required")
                rows.append(_row(provider="azure", service="apim", account=sub, region="", name=a["name"],
                                 id=f"{s['name']}/{a['name']}",
                                 endpoint=f"{s.get('gateway_url', '')}/{a.get('path', '')}".rstrip("/"),
                                 exposure="private" if private else "public",
                                 protocol=f"{a.get('api_type', '')} {' '.join(a.get('protocols', []))}".strip(),
                                 auth="subscription key" if req else ("none at gateway" if req is False else "unknown"),
                                 unauthenticated_routes="all" if req is False else 0,
                                 waf="unknown", logging="unknown",
                                 transport="https+http-allowed" if "http" in a.get("protocols", []) else "https",
                                 notes="check APIM policies for JWT validation"))
        for w in azure.get("webapps", []):
            private = w.get("public_network_access") == "Disabled"
            rows.append(_row(provider="azure", service="app-service", account=sub, region="", name=w["name"],
                             id=w["name"], endpoint=w.get("host", ""), exposure="private" if private else "public",
                             protocol=w.get("kind", ""), auth="app-level (not visible)", waf="unknown",
                             logging="unknown",
                             transport="https+http-allowed" if w.get("https_only") is False else "https",
                             notes="check Easy Auth and access restrictions"))
        for f in azure.get("frontdoor", []):
            for host in f.get("endpoints", []):
                rows.append(_row(provider="azure", service="front-door", account=sub, region="global",
                                 name=f["profile"], id=f"{f['profile']}/{host}", endpoint=host, exposure="public",
                                 protocol="HTTPS", auth="app-level (not visible)",
                                 waf=_yn(f.get("waf_policies", 0) > 0), logging="unknown", transport="https"))
    return rows


# --------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------

def _write_csv(path, fields, rows):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)


def write_outputs(out_root: Path, aws, azure, rows, spec_rows, now, params):
    run_dir = out_root / f"{TOOL_NAME}_{now.strftime('%Y%m%dT%H%M%SZ')}"
    (run_dir / "collected").mkdir(parents=True, exist_ok=False)
    if aws is not None:
        (run_dir / "collected" / "aws.json").write_text(json.dumps(aws, indent=2, default=str), encoding="utf-8")
    if azure is not None:
        (run_dir / "collected" / "azure.json").write_text(json.dumps(azure, indent=2, default=str), encoding="utf-8")
    _write_csv(run_dir / "api-inventory.csv", INVENTORY_FIELDS, rows)
    if spec_rows is not None:
        _write_csv(run_dir / "openapi-operations.csv", SPEC_FIELDS, spec_rows)
    flag_counts = {}
    for r in rows:
        for f in r["flags"].split():
            flag_counts[f] = flag_counts.get(f, 0) + 1
    summary = {"tool": TOOL_NAME, "tool_version": TOOL_VERSION, "run_utc": now.isoformat(), "parameters": params,
               "entry_points": len(rows), "public": sum(1 for r in rows if r["exposure"] == "public"),
               "flags": flag_counts, "spec_operations": len(spec_rows or []),
               "azure_errors": (azure or {}).get("errors", []), "mode": "read-only"}
    (run_dir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    lines = [f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(run_dir).as_posix()}"
             for p in sorted(run_dir.rglob("*")) if p.is_file()]
    (run_dir / "manifest-sha256.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    return run_dir, summary


def build_parser():
    p = argparse.ArgumentParser(description="Read-only API inventory for AWS and Azure, plus OpenAPI discovery.")
    p.add_argument("--output-path", required=True, help="Approved folder, outside this toolkit and any git repo.")
    p.add_argument("--aws", action="store_true", help="Collect from AWS (boto3, default credential chain).")
    p.add_argument("--profile", help="AWS profile.")
    p.add_argument("--region", nargs="+", help="AWS regions (default: the profile's region).")
    p.add_argument("--all-regions", action="store_true", help="AWS: every enabled region.")
    p.add_argument("--azure", action="store_true", help="Collect from Azure via the az CLI (run az login first).")
    p.add_argument("--subscription", help="Azure subscription ID or name (default: current).")
    p.add_argument("--spec-folder", help="Local folder to search for OpenAPI/Swagger files.")
    p.add_argument("--offline-input", help="Folder with aws.json and/or azure.json from an earlier run; no cloud calls.")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        out_root = resolve_output_dir(args.output_path)
    except OutputPathError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if not (args.aws or args.azure or args.spec_folder or args.offline_input):
        print("ERROR: choose at least one of --aws, --azure, --spec-folder, --offline-input.", file=sys.stderr)
        return 2

    aws = azure = None
    if args.offline_input:
        d = Path(args.offline_input)
        if (d / "aws.json").exists():
            aws = json.loads((d / "aws.json").read_text(encoding="utf-8"))
        if (d / "azure.json").exists():
            azure = json.loads((d / "azure.json").read_text(encoding="utf-8"))
    if args.aws:
        aws = collect_aws(args.profile, args.region, args.all_regions)
    if args.azure:
        azure = collect_azure(args.subscription)
    spec_rows = discover_specs(Path(args.spec_folder)) if args.spec_folder else None

    rows = build_rows(aws, azure)
    now = datetime.now(timezone.utc).replace(microsecond=0)
    params = {"aws": args.aws, "azure": args.azure, "regions": args.region, "all_regions": args.all_regions,
              "spec_folder": bool(args.spec_folder), "offline": bool(args.offline_input)}
    run_dir, summary = write_outputs(out_root, aws, azure, rows, spec_rows, now, params)
    print(f"{TOOL_NAME} {TOOL_VERSION}: {summary['entry_points']} entry points, {summary['public']} public, "
          f"flags {summary['flags']}, {summary['spec_operations']} spec operations.")
    print(f"Results: {run_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
