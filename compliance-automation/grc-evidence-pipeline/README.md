# GRC Evidence Engineering

A GitHub Actions pipeline that validates security controls, collects immutable audit evidence, and maps the results to SOC 2 and NIST 800-53. The pipeline runs against the repository it lives in: it audits this repo's own controls and collects evidence about them.

## What it does

On every pull request and merge to main, plus a weekly schedule, the pipeline runs five steps:

1. **Access gate.** Branch protection on main requires a pull request with at least one approving review. Direct pushes are blocked. (SOC 2 CC8.1, NIST CM-3)
2. **Security and configuration checks.** Gitleaks scans for exposed secrets and Checkov scans infrastructure and policy as code. The run fails immediately on a finding. (SOC 2 CC6.1, CC7.1, NIST SA-11)
3. **Automated evidence collection.** `collect-evidence.sh` pulls read-only snapshots: run metadata, the last 20 commits, main branch protection rules, and the workflow files present. (NIST AU-2, CA-7)
4. **Immutable packaging.** `verify-immutability.sh` generates a SHA-256 manifest for the bundle and re-hashes every file to verify it. The bundle is uploaded as a workflow artifact with 90-day retention. (SOC 2 CC7.2, NIST AU-9)
5. **Control mapping validation.** `validate-evidence.py` checks that both control mappings parse, every control lists evidence, and every evidence file named is present in the bundle.
6. **Jira audit trail (optional).** If `JIRA_BASE_URL`, `JIRA_API_TOKEN`, and `JIRA_ISSUE_KEY` are set as repository secrets, the pipeline posts a summary comment with a link to the evidence artifact on the Jira issue. Without those secrets the step is skipped.

## Control coverage

| Framework | Controls | Evidence |
| --- | --- | --- |
| SOC 2 | CC6.1, CC7.1, CC7.2, CC8.1 | `controls/soc2-tsc-mapping.yaml` |
| NIST 800-53 Rev. 5 | CM-2, CM-3, CM-5, SA-11, AU-2, AU-9, AC-6, IA-5 | `controls/nist-800-53-mapping.yaml` |

Each control in the mappings lists its check, the evidence file it produces, and its pass criteria. The full audit checklist is in `checklists/lean-cicd-audit.md`.

## Repository layout

```
grc-evidence-pipeline/
  README.md
  controls/
    nist-800-53-mapping.yaml
    soc2-tsc-mapping.yaml
  checklists/
    lean-cicd-audit.md
  scripts/
    collect-evidence.sh
    verify-immutability.sh
    validate-evidence.py
  evidence/
    README.md
    sample-evidence-manifest.json
```

The workflow itself lives at the repository root, `.github/workflows/grc-evidence.yml`, because GitHub only runs workflows from that folder. Every action in it is pinned to a commit SHA, and the workflow runs with read-only permissions.

## How to run it

The workflow runs automatically on pull requests and pushes to main that touch this project or the workflow file, on a weekly schedule (Mondays, 06:00 UTC), and on manual dispatch.

To run the scripts locally:

```bash
bash scripts/collect-evidence.sh /tmp/evidence-test
bash scripts/verify-immutability.sh /tmp/evidence-test
python3 scripts/validate-evidence.py --controls controls --evidence /tmp/evidence-test
```

`collect-evidence.sh` needs the GitHub CLI (`gh`) and a `GH_TOKEN` to read branch protection rules. Without them it records branch protection as unavailable and keeps going.

## Jira setup

Jira is optional. To enable the audit trail step, add three repository secrets: `JIRA_BASE_URL` (for example `https://your-domain.atlassian.net`), `JIRA_API_TOKEN` (a base64-encoded `email:api-token` value for Jira Cloud), and `JIRA_ISSUE_KEY` (the issue to comment on, for example `GRC-123`).

## What this proves

CI/CD pipeline auditing end to end: the pipeline is the control, and the evidence it produces is the audit trail. The same discipline as the IAM audit kit, applied to the pipeline itself: every claim maps to a control, every control maps to evidence, and every evidence file is hashed so tampering is detectable.

## Lessons learned

- A pipeline that audits itself has to pass its own checks. Every action here is pinned to a commit SHA, because a pipeline that flags unpinned actions cannot itself use unpinned actions.
- Evidence collection must degrade gracefully. Branch protection may not be configured, and the CLI may not be available. Recording "unavailable" with a reason is better than failing the run, and it is itself auditable.
- A hash is only useful if something verifies it. The manifest is generated and verified in the same run, so a tampered file fails the build instead of sitting unnoticed in storage.

## Origin

Adapted from a Bitbucket Pipelines blueprint to GitHub Actions. The structure, controls, and checklist are the same; the pipeline definition, authentication, and artifact storage are GitHub-native.
