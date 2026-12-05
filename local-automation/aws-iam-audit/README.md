# AWS IAM Audit (local run)

Read-only audit of one AWS account's IAM posture. Built for SOC 2 CC6.1, CC6.2, CC6.3 and NIST SP 800-53 AC-2, AC-6, IA-2, IA-5 evidence, matching the AWS half of the [IAM Quarterly Access Audit](../../compliance-automation/iam-quarterly-audit/) runbook.

## What it checks

| Check ID | Severity | Source |
|---|---|---|
| `ROOT_NO_MFA`, `ROOT_ACCESS_KEY_ACTIVE` | critical | Credential report |
| `ROOT_RECENTLY_USED` (last 30 days) | medium | Credential report |
| `CONSOLE_USER_NO_MFA` | high | Credential report |
| `CONSOLE_PASSWORD_UNUSED`, `ACCESS_KEY_OLD`, `ACCESS_KEY_UNUSED` | medium | Credential report |
| `PRIVILEGED_IAM_USER` (direct or via group) | high | Account authorization details |
| `PRIVILEGED_ROLE_UNUSED` | high | Account authorization details (RoleLastUsed) |
| `ROLE_UNUSED` | low | Account authorization details (RoleLastUsed) |
| `ACCESS_ANALYZER_NONE` | medium | IAM Access Analyzer |
| `ACCESS_ANALYZER_<findingType>` (ACTIVE only) | high for external access, medium otherwise | IAM Access Analyzer |

"Privileged" means AdministratorAccess, IAMFullAccess, PowerUserAccess, or any Allow statement with `*` or `iam:*` on resource `*`, or Allow with `NotAction`. Customer managed policies are checked on their default version only. Service-linked roles are skipped. Thresholds default to 90 days and can be changed.

Not yet covered: permission boundaries and SCPs (a privileged policy may be limited by either), per-service last-accessed detail, and multi-region Access Analyzer. Review privileged rows with that in mind.

## Permissions

Read-only. Either the AWS managed `SecurityAudit` policy, or the minimal custom policy in [iam-audit-readonly-policy.json](iam-audit-readonly-policy.json). The action list is unverified against a live account: confirm it in the AWS Service Authorization Reference before first use.

`iam:GenerateCredentialReport` asks AWS to rebuild the account's credential report. It changes no identity, policy, or access.

## Prerequisites

- Python 3.9 or later
- `python -m pip install --user boto3`
- A signed-in AWS session, for example `aws sso login --profile <your-audit-profile>`

## Run

```bash
python aws_iam_audit.py --output-path "<approved evidence folder>" --profile <your-audit-profile> --region us-east-1
```

Options: `--key-max-age-days 90`, `--unused-days 90`, `--offline-input <folder>` to analyze saved exports with no AWS calls.

Try it first with the synthetic data, no AWS account needed:

```bash
python aws_iam_audit.py --output-path "<any folder outside this toolkit>" --offline-input tests/fixtures
```

## Output

A new folder `aws-iam-audit_<UTC timestamp>/` under the output path:

- `findings.csv`: one row per finding, sorted by severity
- `privileged-principals.csv`: every user, group, and role with broad privilege, and where it comes from
- `summary.json`: tool version, account ID, caller ARN, region, parameters, counts
- `raw/`: credential report, authorization details, Access Analyzer data as collected
- `manifest-sha256.txt`: SHA-256 of every file above

The script exits with code 2 and writes nothing if the output path is inside this toolkit folder or inside a git working tree.

## Tests

```bash
python -m unittest discover -s tests -v
```

All fixtures are synthetic.
