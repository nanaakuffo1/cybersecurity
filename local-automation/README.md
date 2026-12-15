# Local Automation

Scripts built here, run somewhere else. Each script in this folder is designed to be downloaded as a plain copy and run on a work machine, with every result written to an approved work location outside the script folder. Nothing produced by a run ever comes back to this repo.

## Scripts

| Script | What it does | Language | Writes |
|---|---|---|---|
| [aws-iam-audit](aws-iam-audit/) | Read-only AWS IAM audit: credential report, root and MFA, key age, unused keys and roles, privileged principals, IAM Access Analyzer findings | Python 3 + boto3 | Findings CSV, privileged principals CSV, raw exports, summary, SHA-256 manifest |
| [entra-id-evidence](entra-id-evidence/) | Read-only Entra ID evidence export: users and sign-in activity, MFA registration, Conditional Access, admin roles | PowerShell 7 + Microsoft Graph | CSV and JSON exports, summary, SHA-256 manifest |
| [entra-privilege-audit](entra-privilege-audit/) | Offline privileged access review: compares Entra ID role holders from entra-id-evidence against your approved access list; flags unapproved, expired, no MFA, dormant, disabled, guest, and non-user role holders | Python 3 (standard library) | Findings CSV, privileged roster CSV, summary, SHA-256 manifest |
| [prowler-scan](prowler-scan/) | Read-only Prowler scan (AWS, Azure, M365) with SOC 2, NIST 800-53, CIS, ISO 27001 reports, rolled up to the runbook controls | Python wrapper + Prowler | Prowler CSV, OCSF JSON, HTML, compliance CSVs, control evidence summary, SHA-256 manifest |
| [grc-findings](grc-findings/) | Converts aws-iam-audit and prowler-scan runs into GRC Findings (one JSON per resource, SOC 2 and NIST 800-53 control IDs), format from GRCEngClub/claude-grc-engineering (MIT) | Python | `grc-findings.jsonl` in the run folder, manifest refreshed |
| [api-inventory](api-inventory/) | Read-only API inventory across AWS and Azure with auth, WAF, logging, HTTPS flags; offline hidden API discovery from exported logs, AI service egress, and code scan for routes and AI keys | Python + boto3, Azure CLI | API inventory CSV, OpenAPI operations, observed and undocumented endpoints, AI egress, code findings, SHA-256 manifest |
| [crosswalk-evidence](crosswalk-evidence/) | Rolls GRC Findings up per NIST 800-53 control and writes automated result, coverage, run date and SHA-256 evidence references into a copy of the Control Readiness Crosswalk; manual status stays in charge | Python + openpyxl | New workbook copy, evidence rollup CSV, summary, SHA-256 manifest |

## Rules every script here follows

1. **Output path is a required parameter.** `--output-path` (Python) or `-OutputPath` (PowerShell). There is no default.
2. **The script refuses unsafe output locations.** It stops before writing anything if the output path is inside this toolkit folder or inside any git working tree.
3. **Read-only by default.** Only read or list API calls. Any future script that needs a write action must say so in its name and README and needs Nana's approval before it is merged.
4. **No identifiers or secrets in code.** No tenant IDs, account IDs, profile names, keys, or tokens. Sign-in uses the platform's own flow (`aws sso login`, `Connect-MgGraph`) and anything run-specific is a parameter.
5. **Every run is traceable.** Each run creates a timestamped subfolder with a `summary.json` (tool version, parameters, counts) and a `manifest-sha256.txt` so the evidence can be verified later.
6. **Tested with synthetic data only.** Tests use made-up fixtures (account `123456789012`, `*.example` users). No real exports are ever added to this repo.
7. **Second line of defense.** The [.gitignore](.gitignore) here blocks CSV, JSON, logs, archives, and output folders, with an exception only for `tests/fixtures/` and documented policy templates.

## Before you run anything at work

Confirm with your employer's policy that you may run your own scripts on a work machine and against the work account or tenant, and where evidence must be stored. Read the script first: each one is short on purpose. If policy requires it, have the script reviewed or approved through your normal change process before the first run.

## Download and run (plain copy, no git link)

1. On GitHub, open the repo and choose **Code > Download ZIP**. The repo is private, so this needs a GitHub sign-in. If signing in to a personal GitHub account on a work machine is not allowed, download on a personal device and move the ZIP by an approved method.
2. Extract the ZIP and keep only the `local-automation/` folder (or only the one script folder you need). Delete the rest.
3. The ZIP contains no `.git` folder, so the copy has no link back to this repo. Confirm with `dir -Force` (Windows) or `ls -a` (macOS/Linux): there should be no `.git` entry. Do not run `git init` or `git clone` in that folder.
4. Windows only: files downloaded from the internet are marked as such. After reading the scripts, unblock them so a `RemoteSigned` policy will run them:
   ```powershell
   Get-ChildItem -Recurse .\local-automation | Unblock-File
   ```
5. Pick an approved output location (for example a work evidence share) and pass it as the output path.
6. Follow the README in the script folder for prerequisites and the run command.

## Keeping work and personal separate

- Results go only to the work location you pass in. They never belong in this repo, in a personal cloud drive, or in a chat.
- Do not edit the scripts on the work machine and copy them back. Make changes here, on a branch, with tests, then download a fresh copy.
- If a run surfaces something that should change a script, write the change here using synthetic data that reproduces the shape of the problem, not the real data.

## Adding a new script

Create a folder under `local-automation/` with the script, a README (purpose, permissions needed, run command, outputs), and `tests/` with synthetic fixtures. Reuse the output path guard pattern from an existing script. Open a small PR; review is required before merge.
