# Prowler Scan (local run)

Runs [Prowler](https://github.com/prowler-cloud/prowler), the open-source cloud security scanner (Apache-2.0), read-only against AWS, Azure, or Microsoft 365, and turns its output into control evidence for the [IAM Quarterly Access Audit](../../compliance-automation/iam-quarterly-audit/) controls. Prowler is installed with pip on the work machine; it is not copied into this repo.

Tested against Prowler 5.54.0 (December 2026): command flags, framework names, and every mapped check ID were checked against that version. Not yet run against a real account or tenant.

## How it works

1. Prowler signs in with your existing session (AWS profile or SSO, `az login`), calls read-only list and describe APIs, and runs a few hundred checks. Each check produces PASS, FAIL, or MANUAL per resource.
2. Prowler maps every check to the frameworks it ships with and writes one compliance CSV per framework you ask for. Defaults:
   - AWS: SOC 2, NIST SP 800-53 Rev. 5, CIS 7.0
   - Azure: SOC 2, CIS 6.0, ISO 27001:2022
   - Microsoft 365 (Entra, Exchange, Teams, SharePoint): CIS 7.0, ISO 27001:2022. Prowler has no SOC 2 or NIST 800-53 mapping for M365, so use the repo control map below for those.
   Change them with `--compliance`. List what your Prowler version supports with `prowler aws --list-compliance`.
3. This wrapper then reads Prowler's findings and rolls them up two ways:
   - `control-evidence-summary.csv`: the 13 runbook controls plus CloudTrail, each with PASS / FAIL / NO DATA / MANUAL, counts, a sample of failing resources, and the evidence file to cite. Mapping lives in [control-map.csv](control-map.csv), one row per Prowler check.
   - `framework-requirements-summary.csv`: pass, fail, and manual counts per requirement for each framework (for example SOC 2 `cc_6_1`).
4. Every run gets a timestamped folder, a `summary.json` (Prowler version, exact command, exit code, counts), and a SHA-256 manifest.

## Evidence mapping: how to read it

| Status | Meaning | What to do |
|---|---|---|
| PASS | Every mapped check passed for every resource | Cite the control row and `prowler/prowler-<provider>.csv` |
| FAIL | At least one resource failed a mapped check | Remediate, then re-run and confirm PASS before closing (gap 9 practice) |
| NO DATA | Mapped checks returned nothing (service not used, or no permission) | Confirm which; no data is not a pass |
| MANUAL | No automated check covers it (controls 10, 11, 13) | Collect evidence the manual way, per the runbook |

`automated_coverage` says how much of the control the mapped checks actually prove: `full`, `partial` (one aspect only, for example SAML present is not the same as all people using SSO), or `manual`. The mapping is a draft for your review: it is my read of each check against the control's pass criterion, not an auditor-approved crosswalk. Prowler's own framework mappings are also its vendor's interpretation.

Muted findings (from a `--mutelist-file` of accepted risks) are counted separately and do not change the status. Keep the mutelist with the evidence so the exception is documented.

## Overlap with aws-iam-audit

Prowler covers most of what [aws-iam-audit](../aws-iam-audit/) checks: root MFA and keys, console users without MFA, key rotation, unused keys and passwords, admin policies, Access Analyzer. Keep both for now, for different jobs:

- **Prowler**: broad posture across every AWS service plus framework reports. Needs SecurityAudit, ViewOnlyAccess, and an extra policy.
- **aws-iam-audit**: the access review itself. It lists every privileged principal with where the privilege comes from (direct, group, inline, customer policy), flags unused roles, and keeps the raw credential report. It needs only 6 read actions and one dependency.

If Prowler's output proves enough for the quarterly review after a few runs, retire aws-iam-audit.

## Permissions (read-only)

| Provider | What to grant | Notes |
|---|---|---|
| AWS | `SecurityAudit` and `job-function/ViewOnlyAccess` managed policies, plus Prowler's `prowler-additions-policy.json` | Read the additions policy in the Prowler repo (`permissions/`) before attaching it. Without it, a few checks report errors; nothing else changes. |
| Azure | `Reader` on each subscription. For Entra checks, Graph `AuditLog.Read.All`, `Directory.Read.All`, `Policy.Read.All` | Prowler's docs also suggest a custom role with `Microsoft.Web/sites/host/listkeys/action` and `.../config/list/Action`. Those read function app keys and settings, which are secrets. Leave that role off; 4 App Service checks will not run. |
| M365 | Graph `AuditLog.Read.All`, `Directory.Read.All`, `Policy.Read.All`, `SharePointTenantSettings.Read.All`; optional `AccessReview.Read.All` and `RoleManagementPolicy.Read.Directory` (Entra ID P2) | With `az login` as a user (delegated), only Graph checks run. Exchange and Teams checks need app-only auth with Global Reader and `Exchange.ManageAsApp`, plus PowerShell 7.4+ and `--init-modules`. |

Source: Prowler documentation, AWS, Azure, and Microsoft 365 authentication pages, read December 5, 2026. Confirm against the version you install.

## What the wrapper will never do

It builds the Prowler command itself, with no pass-through of other flags. It never uses `--fixer` (changes resources), `--security-hub`, `--slack`, `--shodan`, `--output-bucket` (send results outside your folder), or `--scan-secrets-validate` (sends discovered secrets to third parties to test them). Tests enforce this.

## Prerequisites

```bash
python -m pip install --user prowler==5.54.0
# AWS: aws sso login --profile <audit-profile>
# Azure / M365: az login   (install the Azure CLI first)
```

## Run

```bash
# See the exact Prowler command without running it
python run_prowler_scan.py aws --output-path "<approved evidence folder>" --profile <audit-profile> --dry-run

python run_prowler_scan.py aws   --output-path "<approved evidence folder>" --profile <audit-profile>
python run_prowler_scan.py azure --output-path "<approved evidence folder>" --subscription-id <sub-id>
python run_prowler_scan.py m365  --output-path "<approved evidence folder>"
```

Other options: `--region`, `--compliance`, `--auth {az-cli,browser,sp-env,certificate}`, `--tenant-id`, `--mutelist-file`, `--init-modules` (M365), `--map-only <run folder>` to rebuild the summaries from an earlier run.

A full AWS scan across all regions can take 30 to 90 minutes. Use `--region` to narrow it for a first run.

## Scheduling (after a few manual runs)

The project plan still lists "weekly schedule now or manual runs first" as an open decision, so run it by hand first. When ready:

**Windows Task Scheduler** (runs as you, only while you are signed in, no stored password):

```powershell
.\scheduling\Register-ProwlerScanTask.ps1 -Provider aws -OutputPath 'D:\Evidence\Prowler' -AwsProfile audit -DayOfWeek Monday -At '07:00'
Start-ScheduledTask -TaskName LocalAutomation-Prowler-aws   # test it once
Unregister-ScheduledTask -TaskName LocalAutomation-Prowler-aws -Confirm:$false   # remove
```

**cron** (macOS or Linux), Mondays 07:00 local time:

```cron
0 7 * * 1  cd /path/to/local-automation/prowler-scan && /usr/bin/python3 run_prowler_scan.py aws --output-path "/approved/evidence/prowler" --profile audit >> "/approved/evidence/prowler/cron.log" 2>&1
```

Unattended runs use your cached sign-in. AWS SSO and `az login` sessions expire, so an unattended run may fail with a sign-in error, which is recorded in the run folder. A long-lived key or client secret for scheduling is a separate decision with its own risk; do not add one without approval, and never put it in a script.

## Tests

```bash
python -m unittest discover -s tests -v
```

Synthetic fixtures only. Two tests check framework names and mapped check IDs against the installed Prowler and skip if Prowler is not installed.
