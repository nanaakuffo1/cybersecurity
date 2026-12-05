# API Inventory and Hidden API Discovery (local run)

Two scripts for the API security question "what APIs do we actually have, and which ones does nobody know about?"

| Script | Looks at | Answers |
|---|---|---|
| `api_inventory.py` | AWS and Azure control plane (read-only), plus OpenAPI files | Which API entry points are registered, which are public, and which lack auth, WAF, logging, or HTTPS |
| `shadow_api_discovery.py` | Logs and code you export to your machine (offline) | Which endpoints are actually being called but are not in the inventory or any spec, which AI services are being used, and where AI keys sit in code |

Map findings to the [OWASP API Security Top 10 (2023)](https://owasp.org/API-Security/editions/2023/en/0x11-t10/), mainly API9 Improper Inventory Management, API2 Broken Authentication, and API8 Security Misconfiguration.

## 1. api_inventory.py

### What it lists

| Provider | Entry points | Flags it can set |
|---|---|---|
| AWS | API Gateway REST APIs (methods with no auth), HTTP and WebSocket APIs (routes with no auth), AppSync GraphQL APIs, Application Load Balancers, Lambda function URLs, CloudFront distributions | `PUBLIC_UNAUTHENTICATED`, `NO_WAF`, `NO_LOGGING`, `HTTP_ALLOWED` |
| Azure | API Management APIs (subscription key required or not), App Service and Function apps, Front Door Standard/Premium endpoints | same |
| Specs | Every operation in OpenAPI 3 or Swagger 2 files (JSON, or YAML with PyYAML) under `--spec-folder`, with whether security is declared | n/a |

Where the auth decision happens inside the application (ALB, CloudFront, App Service, Front Door), the row says `app-level (not visible)` instead of guessing. A flag is a lead to check, not a confirmed finding.

### Secrets stay out

Raw API responses are never saved. Each record is reduced to a fixed list of fields, so API Gateway stage variables, Lambda environment variables, CloudFront origin custom headers, and App Service settings, which often hold secrets, never reach the output. Tests feed fake secrets through stubbed AWS and Azure responses and confirm they do not appear.

### Permissions (read-only)

- AWS: [api-inventory-readonly-policy.json](api-inventory-readonly-policy.json) (11 list/get/describe actions; `apigateway:GET` is read-only). The AWS managed `SecurityAudit` policy should also cover it; not verified action by action.
- Azure: `Reader` on the subscription, signed in with `az login`. The script only runs `list` and `show` commands.

### Run

```bash
python -m pip install --user boto3 pyyaml       # pyyaml only needed for YAML specs
python api_inventory.py --output-path "<approved evidence folder>" --aws --profile <audit-profile> --all-regions
python api_inventory.py --output-path "<approved evidence folder>" --azure --subscription <sub-id>
python api_inventory.py --output-path "<approved evidence folder>" --aws --azure --spec-folder "<folder of OpenAPI files>"
```

Output, in `api-inventory_<UTC timestamp>/`: `api-inventory.csv`, `openapi-operations.csv`, `collected/aws.json` and `azure.json` (sanitized), `summary.json`, `manifest-sha256.txt`. Use `--offline-input <that collected folder>` to rebuild the CSV without cloud calls.

## 2. shadow_api_discovery.py

Offline only: it reads files on disk and makes no network or cloud calls. You export the logs yourself, read-only, by your normal approved process.

### Hidden endpoints from access logs

```bash
python shadow_api_discovery.py --output-path "<approved evidence folder>" \
  --access-logs "<folder of exported logs>" \
  --inventory-run "<approved evidence folder>/api-inventory_20261205T070000Z"
```

- Formats: ALB access logs, CloudFront standard logs, API Gateway JSON access logs, Azure Front Door and Application Gateway JSON diagnostic logs. `.gz` files are fine.
- Each request becomes host + method + path. IDs are collapsed (`/users/123` becomes `/users/{id}`; also `{uuid}`, `{hex}`, `{email}`, `{token}`). Query strings and client IPs are dropped and never written.
- Each endpoint is classified:
  - `UNKNOWN_HOST`: the host is not in the inventory. Strongest shadow API signal (for example a forgotten staging host behind Front Door).
  - `UNDOCUMENTED_ENDPOINT`: known host, but no OpenAPI operation matches. Spec base paths such as `/prod` or `/api` are handled.
  - `documented`: matches a spec operation.
  - `(all 4xx: likely probing, verify)` is added when every hit failed, which is usually an outside scanner, not a real API.
- `documented-not-observed.csv` lists spec operations nobody called in the log window: candidates for zombie or retired endpoints.

### AI service egress

```bash
python shadow_api_discovery.py --output-path "<approved evidence folder>" --egress-logs "<proxy, firewall, or DNS logs>"
```

Counts traffic to about 25 AI API and AI chat domains (OpenAI, Azure OpenAI, Anthropic, Gemini and Vertex, AWS Bedrock, Mistral, Cohere, Groq, DeepSeek, xAI, Hugging Face, OpenRouter, plus ChatGPT, Claude, Gemini, and Copilot web apps). Works on any text log that contains host names. `kind` separates programmatic API use from people using chat apps.

### Code scan

```bash
python shadow_api_discovery.py --output-path "<approved evidence folder>" --code-folder "<local source folder>" --spec-folder "<OpenAPI folder>"
```

- Route definitions in Express, Flask, FastAPI, Spring, ASP.NET (attribute and minimal APIs), Django, and Go, each marked `documented_in_spec` yes or no.
- AI SDK use: OpenAI, Anthropic, Google Gen AI, Azure OpenAI, Bedrock, LangChain.
- AI API key patterns: Anthropic, OpenAI, Google, Hugging Face, Groq, xAI. Reported as file, line, key type, and the first 8 characters of its SHA-256 hash (to track the same key across files). The key itself is never written or printed. Treat any hit as exposed and rotate it.

## What these scripts cannot see

- **Anything with no log and no registration.** An API on a VM or container with its own public IP and no load balancer, gateway, or CDN in front never shows up in either script. Cross-check with the Prowler scan (public IPs, security groups) and your external attack surface.
- **APIs outside AWS and Azure.** Other clouds, on-premises, SaaS-hosted APIs, and partner-hosted endpoints.
- **Traffic you did not export.** Results cover only the log window and sources you provide. Logging must be on: the inventory's `NO_LOGGING` flag shows where it is not.
- **Request bodies, GraphQL operations, and gRPC methods.** Logs show paths, not payloads, so all GraphQL calls look like `POST /graphql`.
- **Auth inside the app.** It flags missing gateway-level auth; it cannot prove an app checks tokens correctly (OWASP API1 and API5 need testing).
- **AI use that does not leave through your proxy or DNS:** personal devices, home networks, browser extensions that tunnel, or AI calls made from a SaaS vendor on your behalf.
- **Routes built dynamically in code,** and frameworks not in the list above.
- **Key patterns:** Azure OpenAI keys are plain 32-character hex with no prefix, so the code scan cannot tell them from other hex strings and does not try. Use your secret scanner (Gitleaks already runs in this repo's pipeline) for full coverage.

## Next steps (not built)

- Traffic-based discovery that watches live traffic: open-source [Akto](https://github.com/akto-api-security/akto), Microsoft Defender for APIs (APIM), or commercial tools (Salt, Traceable, Noname).
- Feed `api-inventory.csv` findings into [grc-findings](../grc-findings/) once the control mapping covers API controls.
- Add Azure Application Gateway and classic Front Door to the inventory.

## Tests

```bash
python -m unittest discover -s tests -v
```

29 tests, synthetic data only. AWS collectors run against botocore stubs, which check every request and response against the real AWS API models. Azure collection uses a fake `az` runner, so the real `az` output field names are not yet confirmed against a live subscription. Fake AI keys are built at run time, so none is committed.
