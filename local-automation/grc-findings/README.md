# GRC Findings converter (local run)

Turns the output of [aws-iam-audit](../aws-iam-audit/) and [prowler-scan](../prowler-scan/) into **GRC Findings**: one JSON document per resource, each with pass or fail per control. The format is the Finding contract from [GRCEngClub/claude-grc-engineering](https://github.com/GRCEngClub/claude-grc-engineering) (MIT). Only its schema file is copied here, unchanged; see [THIRD_PARTY_NOTICES.md](THIRD_PARTY_NOTICES.md).

## Why

Prowler, the IAM audit, and later tools each write their own CSV layout. A single format means one evidence file per run that any crosswalk, gap report, or GRC tool can read, including that toolkit's `/gap-assessment` if you ever use it.

## What it writes

`grc-findings.jsonl` inside the run folder you point it at (the manifest is refreshed). Each resource gets evaluations under these frameworks:

| `control_framework` | Example `control_id` | Source |
|---|---|---|
| `SOC2-TSC-2017` | `CC6.1` | [prowler-scan/control-map.csv](../prowler-scan/control-map.csv) |
| `NIST-800-53-r5` | `IA-2(1)` | same map |
| `LOCAL-RUNBOOK` | `1` to `13`, `obs` | IAM Quarterly Access Audit control number |
| `PROWLER` | `iam_root_mfa_enabled` | Prowler check ID (prowler-scan runs) |
| `LOCAL-AWS-IAM-AUDIT` | `CONSOLE_USER_NO_MFA` | aws-iam-audit check ID |

Control IDs are framework-native, so the file joins to any crosswalk keyed on SOC 2 TSC or NIST 800-53 IDs. This tool builds no crosswalk of its own. There is one control map, `prowler-scan/control-map.csv`; edit it there.

Status rules: Prowler PASS, FAIL, MANUAL become `pass`, `fail`, `inconclusive`; muted findings become `skipped` with the reason. When several checks map to one control on the same resource, the worst status wins. aws-iam-audit only reports failures, so a resource missing from its output is not proof of a pass.

## Run

```bash
python to_grc_findings.py "<approved evidence folder>/prowler-scan_aws_20261205T070000Z"
python to_grc_findings.py "<approved evidence folder>/aws-iam-audit_20261205T070000Z"
```

Offline only: no network calls and no cloud access. It refuses run folders inside this toolkit or inside a git working tree.

## What was not brought over, and why

The rest of claude-grc-engineering is Claude Code plugins. They need Claude Code on the work machine, keep config and cached evidence in the home folder rather than the approved location, download SCF crosswalk data from the internet (CC BY-ND 4.0, which cannot be modified or redistributed), and mostly wrap other inspector tools. That does not fit the plain-copy, output-outside-the-repo model here.

## Tests

```bash
python -m unittest discover -s tests -v
```

Synthetic fixtures from the sibling scripts. Schema validation tests need `jsonschema` (`python -m pip install --user jsonschema`) and skip without it.
