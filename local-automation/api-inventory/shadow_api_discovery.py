#!/usr/bin/env python3
"""Offline hidden (shadow) API discovery from logs and code you export locally.

Reads files you already have on disk. Makes no network calls and touches no
cloud account. Three independent analyses, use any combination:

1. Access logs  (--access-logs): ALB, CloudFront standard logs, API Gateway JSON
   access logs, Azure Front Door / Application Gateway JSON diagnostic logs.
   Extracts host + method + path, normalizes IDs ({id}, {uuid}, {hex}, {token},
   {email}), drops query strings, then compares against:
     - known hosts from an api-inventory run (--inventory-run), and
     - documented operations from OpenAPI specs (--spec-folder or the run's
       openapi-operations.csv).
   Classifies each observed endpoint as documented, UNDOCUMENTED_ENDPOINT
   (known host, not in any spec), or UNKNOWN_HOST (host not in the inventory).
2. AI egress    (--egress-logs): proxy, firewall, or DNS logs in any text format.
   Counts lookups of known AI API and AI app domains.
3. Code scan    (--code-folder): route definitions (Express, Flask, FastAPI,
   Spring, ASP.NET, Django, Go), AI SDK imports, and AI API key patterns.
   Keys are reported by file, line, and an 8-character SHA-256 fingerprint only.
   The key value is never written or printed.

Output goes to --output-path, outside this toolkit and any git working tree.
"""

from __future__ import annotations

import argparse
import csv
import gzip
import hashlib
import json
import re
import sys
from collections import defaultdict
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import urlsplit

TOOL_NAME = "shadow-api-discovery"
TOOL_VERSION = "0.1.0"
TOOLKIT_ROOT = Path(__file__).resolve().parent.parent

HTTP_METHODS = {"GET", "PUT", "POST", "DELETE", "OPTIONS", "HEAD", "PATCH", "TRACE", "CONNECT"}

# Domain suffix -> (service, kind). kind "api" = programmatic use, "app" = people using a chat app.
AI_DOMAINS = {
    "api.openai.com": ("OpenAI API", "api"),
    "openai.azure.com": ("Azure OpenAI", "api"),
    "cognitiveservices.azure.com": ("Azure AI services", "api"),
    "services.ai.azure.com": ("Azure AI Foundry", "api"),
    "api.anthropic.com": ("Anthropic API", "api"),
    "generativelanguage.googleapis.com": ("Google Gemini API", "api"),
    "aiplatform.googleapis.com": ("Google Vertex AI", "api"),
    "api.mistral.ai": ("Mistral API", "api"),
    "api.cohere.com": ("Cohere API", "api"),
    "api.cohere.ai": ("Cohere API", "api"),
    "api.groq.com": ("Groq API", "api"),
    "api.perplexity.ai": ("Perplexity API", "api"),
    "api.together.xyz": ("Together AI API", "api"),
    "api.deepseek.com": ("DeepSeek API", "api"),
    "api.x.ai": ("xAI API", "api"),
    "openrouter.ai": ("OpenRouter", "api"),
    "api-inference.huggingface.co": ("Hugging Face Inference", "api"),
    "router.huggingface.co": ("Hugging Face Inference", "api"),
    "chatgpt.com": ("ChatGPT", "app"),
    "chat.openai.com": ("ChatGPT", "app"),
    "claude.ai": ("Claude", "app"),
    "gemini.google.com": ("Gemini", "app"),
    "copilot.microsoft.com": ("Microsoft Copilot", "app"),
    "chat.deepseek.com": ("DeepSeek chat", "app"),
    "perplexity.ai": ("Perplexity", "app"),
}
BEDROCK_RE = re.compile(r"^bedrock-(agent-)?runtime(-fips)?\.[a-z0-9-]+\.amazonaws\.com$")

AI_KEY_PATTERNS = [
    ("anthropic_api_key", re.compile(r"sk-ant-[A-Za-z0-9_\-]{20,}")),
    ("openai_api_key", re.compile(r"sk-(?:proj-|svcacct-|admin-)?(?!ant-)[A-Za-z0-9_\-]{32,}")),
    ("google_api_key", re.compile(r"AIza[0-9A-Za-z_\-]{35}")),
    ("huggingface_token", re.compile(r"\bhf_[A-Za-z0-9]{30,}")),
    ("groq_api_key", re.compile(r"\bgsk_[A-Za-z0-9]{40,}")),
    ("xai_api_key", re.compile(r"\bxai-[A-Za-z0-9]{40,}")),
]
AI_SDK_PATTERNS = [
    ("openai_sdk", re.compile(r"(^\s*(from|import)\s+openai\b|require\(['\"]openai['\"]\)|from ['\"]openai['\"])")),
    ("anthropic_sdk", re.compile(r"(^\s*(from|import)\s+anthropic\b|@anthropic-ai/sdk)")),
    ("google_genai_sdk", re.compile(r"(google\.generativeai|google\.genai|@google/genai|@google/generative-ai)")),
    ("azure_openai_sdk", re.compile(r"(AzureOpenAI\b|Azure\.AI\.OpenAI|@azure/openai)")),
    ("bedrock_sdk", re.compile(r"(bedrock-runtime|BedrockRuntime|invoke_model\()")),
    ("langchain", re.compile(r"(^\s*(from|import)\s+langchain|['\"]langchain['\"]|@langchain/)")),
]
ROUTE_PATTERNS = [
    ("express", re.compile(r"\b(?:app|router|server|fastify|api)\.(get|post|put|patch|delete|all|options|head)\(\s*['\"`]([^'\"`]+)['\"`]", re.I)),
    ("flask", re.compile(r"@\w+\.route\(\s*['\"]([^'\"]+)['\"](?:[^)]*methods\s*=\s*[\[(]([^\])]*)[\])])?")),
    ("fastapi", re.compile(r"@\w+\.(get|post|put|patch|delete|options|head)\(\s*['\"]([^'\"]+)['\"]")),
    ("spring", re.compile(r"@(Get|Post|Put|Patch|Delete|Request)Mapping\(\s*(?:(?:value|path)\s*=\s*)?\{?\s*\"([^\"]+)\"")),
    ("aspnet", re.compile(r"\[(?:Http(Get|Post|Put|Patch|Delete)|Route)\(\s*\"([^\"]*)\"")),
    ("aspnet-minimal", re.compile(r"\.Map(Get|Post|Put|Patch|Delete)\(\s*\"([^\"]+)\"")),
    ("django", re.compile(r"\b(?:re_)?path\(\s*r?['\"]([^'\"]*)['\"]")),
    ("go", re.compile(r"\.(HandleFunc|Handle|GET|POST|PUT|DELETE|PATCH)\(\s*\"(/[^\"]*)\"")),
]
CODE_SUFFIXES = {".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".py", ".java", ".kt", ".cs", ".go", ".rb", ".php",
                 ".env", ".json", ".yaml", ".yml", ".toml", ".ini", ".cfg", ".config", ".properties", ".tf", ".sh", ".ps1"}
SKIP_DIRS = {".git", "node_modules", ".venv", "venv", "__pycache__", "dist", "build", ".next", "target", "bin", "obj"}
MAX_FILE_BYTES = 2_000_000

OBSERVED_FIELDS = ["host", "method", "path_pattern", "classification", "hits", "status_2xx", "status_3xx",
                   "status_4xx", "status_5xx", "first_seen", "last_seen", "matched_spec_path", "sources"]
EGRESS_FIELDS = ["service", "kind", "domain", "hits", "source_files"]
CODE_FIELDS = ["file", "line", "kind", "detail", "fingerprint_sha256_8", "documented_in_spec"]
UNSEEN_FIELDS = ["method", "path", "spec_file"]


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
# Path normalization and spec matching
# --------------------------------------------------------------------------

UUID_RE = re.compile(r"^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$")
NUM_RE = re.compile(r"^\d+$")
HEX_RE = re.compile(r"^[0-9a-fA-F]{16,}$")
EMAIL_RE = re.compile(r"^[^@/]+@[^@/]+\.[^@/]+$")
TOKEN_RE = re.compile(r"^[A-Za-z0-9_\-=.]{24,}$")


def normalize_path(path: str) -> str:
    path = path.split("?", 1)[0].split("#", 1)[0] or "/"
    out = []
    for seg in path.split("/"):
        if not seg:
            continue
        if NUM_RE.match(seg):
            out.append("{id}")
        elif UUID_RE.match(seg):
            out.append("{uuid}")
        elif HEX_RE.match(seg):
            out.append("{hex}")
        elif EMAIL_RE.match(seg):
            out.append("{email}")
        elif TOKEN_RE.match(seg) and re.search(r"\d", seg) and re.search(r"[A-Za-z]", seg):
            out.append("{token}")
        else:
            out.append(seg)
    return "/" + "/".join(out)


def template_to_regex(template: str) -> re.Pattern:
    """OpenAPI '/users/{id}', Express '/users/:id', Flask '/users/<int:id>' -> regex over normalized paths."""
    t = template.split("?", 1)[0].strip()
    if not t.startswith("/"):
        t = "/" + t
    parts = []
    for seg in t.strip("/").split("/"):
        if not seg:
            continue
        if (seg.startswith("{") and seg.endswith("}")) or seg.startswith(":") or (seg.startswith("<") and seg.endswith(">")) or seg == "*":
            parts.append(r"[^/]+")
        else:
            parts.append(re.escape(seg))
    return re.compile("^/" + "/".join(parts) + "/?$", re.I)


def canonical_template(template: str) -> str:
    """'/users/{id}', '/users/:id', '/users/<int:id>' -> '/users/{p}' for template-to-template comparison."""
    segs = []
    for seg in template.split("?", 1)[0].strip().strip("/").split("/"):
        if not seg:
            continue
        is_param = (seg.startswith("{") and seg.endswith("}")) or seg.startswith(":") or \
            (seg.startswith("<") and seg.endswith(">")) or seg == "*"
        segs.append("{p}" if is_param else seg.lower())
    return "/" + "/".join(segs)


class SpecIndex:
    def __init__(self, ops):
        """ops: (method, path, spec_file[, servers]). Server URL base paths (e.g. /prod, /api) are
        also accepted as prefixes, since logs usually show the full path."""
        self.ops, self.templates = [], set()
        for op in ops:
            m, p, f = op[0], op[1], op[2]
            servers = op[3] if len(op) > 3 else ""
            prefixes = {""}
            for url in str(servers).split():
                base = urlsplit(url if "://" in url else f"https://{url}").path.rstrip("/")
                if base:
                    prefixes.add(base)
            for prefix in sorted(prefixes):
                self.ops.append((m.upper(), p, template_to_regex(prefix + p), f))
            self.templates.add((m.upper(), canonical_template(p)))

    def has_template(self, method: str, template: str) -> bool:
        canon = canonical_template(template)
        if method.upper() == "ANY":
            return any(t == canon for _, t in self.templates)
        return (method.upper(), canon) in self.templates

    def match(self, method: str, path: str):
        for m, p, rx, f in self.ops:
            if (m == method.upper() or m in ("", "ANY")) and rx.match(path):
                return p
        return None

    def __len__(self):
        return len(self.templates)


def load_spec_ops(spec_folder=None, inventory_run=None) -> list[tuple]:
    ops = []
    if inventory_run:
        f = Path(inventory_run) / "openapi-operations.csv"
        if f.exists():
            with open(f, newline="", encoding="utf-8") as fh:
                ops += [(r["method"], r["path"], r["spec_file"], r.get("servers", "")) for r in csv.DictReader(fh) if r.get("path")]
    if spec_folder:
        sys.path.insert(0, str(Path(__file__).resolve().parent))
        from api_inventory import discover_specs  # same folder
        ops += [(r["method"], r["path"], r["spec_file"], r["servers"]) for r in discover_specs(Path(spec_folder)) if r.get("path")]
    return ops


def load_known_hosts(inventory_run=None) -> set[str]:
    hosts = set()
    if not inventory_run:
        return hosts
    f = Path(inventory_run) / "api-inventory.csv"
    if not f.exists():
        return hosts
    with open(f, newline="", encoding="utf-8") as fh:
        for r in csv.DictReader(fh):
            for token in r.get("endpoint", "").split():
                host = urlsplit(token if "://" in token else f"https://{token}").hostname
                if host:
                    hosts.add(host.lower())
    return hosts


# --------------------------------------------------------------------------
# Access log parsing
# --------------------------------------------------------------------------

ALB_REQUEST_RE = re.compile(r'"([A-Z]+) (\S+) (?:HTTP/[\d.]+|-)"')
ALB_TIME_RE = re.compile(r"\b(\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2})")


def _open_text(path: Path):
    if path.suffix == ".gz":
        return gzip.open(path, "rt", encoding="utf-8", errors="replace")
    return open(path, "r", encoding="utf-8", errors="replace")


def _iter_files(paths):
    for p in paths:
        p = Path(p)
        if p.is_dir():
            yield from sorted(x for x in p.rglob("*") if x.is_file())
        elif p.is_file():
            yield p


def _first(d: dict, *keys):
    for k in keys:
        if k in d and d[k] not in (None, "", "-"):
            return d[k]
    return None


def parse_json_record(rec: dict):
    """API Gateway access logs, Azure Front Door and Application Gateway diagnostics."""
    if isinstance(rec.get("properties"), dict):
        rec = {**rec, **rec["properties"]}
    method = _first(rec, "httpMethod", "method", "requestMethod", "http_method")
    url = _first(rec, "requestUri", "requestUrl", "url", "uri")
    path = _first(rec, "path", "resourcePath", "requestPath")
    host = _first(rec, "hostName", "host", "domainName", "originalHost", "Host")
    route_key = _first(rec, "routeKey")
    if route_key and " " in str(route_key) and not method:
        method, path = str(route_key).split(" ", 1)
    if url and (not path or not host):
        parts = urlsplit(url if "://" in str(url) else f"https://placeholder{url}")
        path = path or parts.path
        if not host and parts.hostname and parts.hostname != "placeholder":
            host = parts.hostname
    status = _first(rec, "status", "httpStatusCode", "httpStatus", "statusCode")
    ts = _first(rec, "time", "requestTime", "timestamp", "TimeGenerated")
    if not method or not path:
        return None
    return {"host": str(host or "unknown").split(":")[0].lower(), "method": str(method).upper(),
            "path": str(path), "status": str(status or ""), "time": str(ts or "")}


def parse_access_logs(paths):
    """Yield dicts host, method, path, status, time, source. Never keeps query strings or client IPs."""
    for path in _iter_files(paths):
        fields = None
        with _open_text(path) as fh:
            for line in fh:
                line = line.rstrip("\n")
                if not line:
                    continue
                if line.startswith("#Fields:"):
                    fields = line[len("#Fields:"):].split()
                    continue
                if line.startswith("#"):
                    continue
                rec = None
                if line.lstrip().startswith("{"):
                    try:
                        rec = parse_json_record(json.loads(line))
                    except json.JSONDecodeError:
                        rec = None
                elif fields:  # CloudFront standard log (tab separated, W3C header)
                    vals = line.split("\t")
                    if len(vals) == len(fields):
                        d = dict(zip(fields, vals))
                        host = d.get("x-host-header") or d.get("cs(Host)") or "unknown"
                        rec = {"host": host.lower(), "method": d.get("cs-method", ""),
                               "path": d.get("cs-uri-stem", "/"), "status": d.get("sc-status", ""),
                               "time": f"{d.get('date', '')}T{d.get('time', '')}"}
                else:  # ALB
                    m = ALB_REQUEST_RE.search(line)
                    if m:
                        u = urlsplit(m.group(2))
                        parts = line.split(" ")
                        status = parts[8] if len(parts) > 8 else ""
                        t = ALB_TIME_RE.search(line)
                        rec = {"host": (u.hostname or "unknown").lower(), "method": m.group(1),
                               "path": u.path or "/", "status": status, "time": t.group(1) if t else ""}
                if rec and rec["method"].upper() in HTTP_METHODS:
                    rec["source"] = path.name
                    yield rec


def analyze_access(records, known_hosts: set, spec: SpecIndex):
    agg = {}
    for r in records:
        key = (r["host"], r["method"].upper(), normalize_path(r["path"]))
        a = agg.setdefault(key, {"hits": 0, "status_2xx": 0, "status_3xx": 0, "status_4xx": 0, "status_5xx": 0,
                                 "first_seen": "", "last_seen": "", "sources": set()})
        a["hits"] += 1
        s = str(r.get("status", ""))[:1]
        if s in "2345" and s:
            a[f"status_{s}xx"] += 1
        t = r.get("time", "")
        if t:
            a["first_seen"] = min(a["first_seen"] or t, t)
            a["last_seen"] = max(a["last_seen"], t)
        a["sources"].add(r["source"])

    rows, seen_spec_paths = [], set()
    for (host, method, path), a in sorted(agg.items()):
        matched = spec.match(method, path) if len(spec) else None
        if matched:
            seen_spec_paths.add((method, matched))
        if known_hosts and host not in known_hosts:
            cls = "UNKNOWN_HOST"
        elif len(spec) and not matched:
            cls = "UNDOCUMENTED_ENDPOINT"
        elif matched:
            cls = "documented"
        else:
            cls = "unclassified (no inventory or spec given)"
        if cls != "documented" and a["hits"] and a["status_4xx"] == a["hits"]:
            cls += " (all 4xx: likely probing, verify)"
        rows.append({"host": host, "method": method, "path_pattern": path, "classification": cls,
                     "hits": a["hits"], "status_2xx": a["status_2xx"], "status_3xx": a["status_3xx"],
                     "status_4xx": a["status_4xx"], "status_5xx": a["status_5xx"],
                     "first_seen": a["first_seen"], "last_seen": a["last_seen"],
                     "matched_spec_path": matched or "", "sources": " ".join(sorted(a["sources"]))})
    order = {"UNKNOWN_HOST": 0, "UNDOCUMENTED_ENDPOINT": 1}
    rows.sort(key=lambda r: (order.get(r["classification"].split(" ")[0], 2), -r["hits"]))
    return rows, seen_spec_paths


# --------------------------------------------------------------------------
# AI egress
# --------------------------------------------------------------------------

DOMAIN_TOKEN_RE = re.compile(r"(?<![A-Za-z0-9.\-])((?:[A-Za-z0-9\-]+\.)+[A-Za-z]{2,})(?![A-Za-z0-9\-])")


def classify_ai_domain(host: str):
    host = host.lower().rstrip(".")
    if BEDROCK_RE.match(host):
        return ("AWS Bedrock", "api")
    for suffix, info in AI_DOMAINS.items():
        if host == suffix or host.endswith("." + suffix):
            return info
    return None


def analyze_egress(paths):
    hits = defaultdict(lambda: {"hits": 0, "files": set(), "service": "", "kind": ""})
    for path in _iter_files(paths):
        with _open_text(path) as fh:
            for line in fh:
                found = set()
                for m in DOMAIN_TOKEN_RE.finditer(line):
                    host = m.group(1).lower()
                    info = classify_ai_domain(host)
                    if info and host not in found:
                        found.add(host)
                        h = hits[host]
                        h["hits"] += 1
                        h["files"].add(path.name)
                        h["service"], h["kind"] = info
    rows = [{"service": v["service"], "kind": v["kind"], "domain": d, "hits": v["hits"],
             "source_files": " ".join(sorted(v["files"]))} for d, v in hits.items()]
    return sorted(rows, key=lambda r: (r["kind"], -r["hits"]))


# --------------------------------------------------------------------------
# Code scan
# --------------------------------------------------------------------------

def _fingerprint(secret: str) -> str:
    return hashlib.sha256(secret.encode("utf-8")).hexdigest()[:8]


def scan_code(folder: Path, spec: SpecIndex):
    rows = []
    for path in sorted(folder.rglob("*")):
        if not path.is_file() or any(p in SKIP_DIRS for p in path.relative_to(folder).parts[:-1]):
            continue
        if path.suffix.lower() not in CODE_SUFFIXES and not path.name.startswith(".env"):
            continue
        try:
            if path.stat().st_size > MAX_FILE_BYTES:
                continue
            text = path.read_text(encoding="utf-8", errors="strict")
        except (UnicodeDecodeError, OSError):
            continue
        rel = path.relative_to(folder).as_posix()
        for n, line in enumerate(text.splitlines(), 1):
            for kind, rx in AI_KEY_PATTERNS:
                for m in rx.finditer(line):
                    rows.append({"file": rel, "line": n, "kind": "ai_key", "detail": kind,
                                 "fingerprint_sha256_8": _fingerprint(m.group(0)), "documented_in_spec": ""})
            for kind, rx in AI_SDK_PATTERNS:
                if rx.search(line):
                    rows.append({"file": rel, "line": n, "kind": "ai_sdk", "detail": kind,
                                 "fingerprint_sha256_8": "", "documented_in_spec": ""})
            for framework, rx in ROUTE_PATTERNS:
                for m in rx.finditer(line):
                    g = m.groups()
                    if framework == "flask":
                        route, methods = g[0], re.findall(r"[A-Za-z]+", g[1] or "GET")
                    elif framework == "django":
                        route, methods = "/" + g[0].lstrip("^").rstrip("$"), ["ANY"]
                    elif framework in ("aspnet",):
                        route, methods = g[1], [(g[0] or "ANY").upper()]
                    else:
                        route, methods = g[1], [g[0].upper()]
                    for method in methods:
                        method = {"ALL": "ANY", "REQUEST": "ANY", "HANDLEFUNC": "ANY", "HANDLE": "ANY"}.get(method.upper(), method.upper())
                        documented = ("yes" if spec.has_template(method, route) else "no") if len(spec) else ""
                        rows.append({"file": rel, "line": n, "kind": "route", "detail": f"{framework} {method} {route}",
                                     "fingerprint_sha256_8": "", "documented_in_spec": documented})
    return rows


# --------------------------------------------------------------------------
# Output
# --------------------------------------------------------------------------

def _write_csv(path, fields, rows):
    with open(path, "w", newline="", encoding="utf-8") as fh:
        w = csv.DictWriter(fh, fieldnames=fields)
        w.writeheader()
        w.writerows(rows)


def build_parser():
    p = argparse.ArgumentParser(description="Offline hidden API discovery from local logs and code.")
    p.add_argument("--output-path", required=True, help="Approved folder, outside this toolkit and any git repo.")
    p.add_argument("--access-logs", nargs="+", help="Files or folders: ALB, CloudFront, API Gateway, Front Door, App Gateway logs (.gz ok).")
    p.add_argument("--inventory-run", help="An api-inventory_* run folder (known hosts and spec operations).")
    p.add_argument("--spec-folder", help="Folder with OpenAPI/Swagger files.")
    p.add_argument("--egress-logs", nargs="+", help="Proxy, firewall, or DNS logs (any text format, .gz ok).")
    p.add_argument("--code-folder", help="Local source folder to scan for routes, AI SDKs, and AI keys.")
    return p


def main(argv=None):
    args = build_parser().parse_args(argv)
    try:
        out_root = resolve_output_dir(args.output_path)
    except OutputPathError as exc:
        print(f"ERROR: {exc}", file=sys.stderr)
        return 2
    if not (args.access_logs or args.egress_logs or args.code_folder):
        print("ERROR: give at least one of --access-logs, --egress-logs, --code-folder.", file=sys.stderr)
        return 2

    now = datetime.now(timezone.utc).replace(microsecond=0)
    run_dir = out_root / f"{TOOL_NAME}_{now.strftime('%Y%m%dT%H%M%SZ')}"
    run_dir.mkdir(parents=True, exist_ok=False)
    spec = SpecIndex(load_spec_ops(args.spec_folder, args.inventory_run))
    known_hosts = load_known_hosts(args.inventory_run)
    summary = {"tool": TOOL_NAME, "tool_version": TOOL_VERSION, "run_utc": now.isoformat(), "mode": "offline, read-only",
               "known_hosts": len(known_hosts), "spec_operations": len(spec)}

    if args.access_logs:
        rows, seen = analyze_access(parse_access_logs(args.access_logs), known_hosts, spec)
        _write_csv(run_dir / "observed-endpoints.csv", OBSERVED_FIELDS, rows)
        unseen, listed = [], set()
        for m, p, _, f in spec.ops:
            if (m, p) not in seen and (m, p, f) not in listed:
                listed.add((m, p, f))
                unseen.append({"method": m, "path": p, "spec_file": f})
        _write_csv(run_dir / "documented-not-observed.csv", UNSEEN_FIELDS, unseen)
        counts = defaultdict(int)
        for r in rows:
            counts[r["classification"].split(" (")[0]] += 1
        summary["observed_endpoints"] = len(rows)
        summary["classification"] = dict(counts)
        summary["documented_not_observed"] = len(unseen)
    if args.egress_logs:
        egress = analyze_egress(args.egress_logs)
        _write_csv(run_dir / "ai-egress.csv", EGRESS_FIELDS, egress)
        summary["ai_services_seen"] = sorted({r["service"] for r in egress})
    if args.code_folder:
        code = scan_code(Path(args.code_folder), spec)
        _write_csv(run_dir / "code-findings.csv", CODE_FIELDS, code)
        summary["code"] = {k: sum(1 for r in code if r["kind"] == k) for k in ("route", "ai_sdk", "ai_key")}
        summary["code"]["routes_not_in_spec"] = sum(1 for r in code if r["documented_in_spec"] == "no")

    (run_dir / "summary.json").write_text(json.dumps(summary, indent=2), encoding="utf-8")
    lines = [f"{hashlib.sha256(p.read_bytes()).hexdigest()}  {p.relative_to(run_dir).as_posix()}"
             for p in sorted(run_dir.rglob("*")) if p.is_file()]
    (run_dir / "manifest-sha256.txt").write_text("\n".join(lines) + "\n", encoding="utf-8")
    print(f"{TOOL_NAME} {TOOL_VERSION}: {json.dumps({k: v for k, v in summary.items() if k not in ('tool', 'tool_version', 'run_utc', 'mode')})}")
    print(f"Results: {run_dir}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
