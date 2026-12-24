# Cybersecurity

A Governance-as-Code portfolio: GRC work built, automated, and audited like software. Policies, risk assessments, and compliance automation live here as version-controlled, auditable artifacts, not static documents.

I build compliance programs that hold up under audit. My work centers on SOC 2, NIST 800-53, NIST 800-171, TX-RAMP L2, GovRAMP, and NIST AI RMF, with PCI DSS, FERPA, GLBA, GDPR, and CCPA/CPRA where they apply. Each project below is a real artifact from that work, sanitized and generic, with the methodology, the evidence, and the trade-offs documented.

## Projects

| Project | Domain | Frameworks | Tools |
|---|---|---|---|
| [IAM Quarterly Access Audit](compliance-automation/iam-quarterly-audit/) | Compliance automation | SOC 2 (CC6.1, CC6.2, CC6.3), NIST SP 800-53 (AC-2, AC-6, IA-2, IA-5, PS-4) | PowerShell, Microsoft Graph, AWS IAM, Excel |
| [GRC Evidence Engineering](compliance-automation/grc-evidence-pipeline/) | Compliance automation | SOC 2 (CC6.1, CC7.1, CC7.2, CC8.1), NIST SP 800-53 (CM-2, CM-3, CM-5, SA-11, AU-2, AU-9, AC-6, IA-5) | GitHub Actions, Bash, Checkov, Gitleaks, Python |
| [Local Automation](local-automation/) | Compliance automation, run locally | SOC 2 (CC6.1, CC6.2, CC6.3), NIST SP 800-53 (AC-2, AC-6, IA-2, IA-5) | Python, boto3, AWS IAM, PowerShell, Microsoft Graph |
| [Policy Document Control](policies-and-standards/) | Governance, document control | NIST SP 800-53 (PM-1, PL-1, AC-1, IR-1 and the controls each document cites) | Markdown, YAML, JSON Schema, Python, GitHub Actions |

## Frameworks mapped

SOC 2, NIST SP 800-53, NIST SP 800-171, NIST AI RMF, TX-RAMP L2, GovRAMP, PCI DSS, FERPA, GLBA, GDPR, CCPA/CPRA.

## Tools

PowerShell, Microsoft Graph, AWS IAM, Excel, GitHub Actions, Bash, Checkov, Gitleaks, Python.

## How this repo is organized

- `policies-and-standards/` — policies, standards, and System Security Plans (SSPs)
- `risk-assessments/` — risk assessment case studies, risk registers, and POA&Ms
- `compliance-automation/` — scripts and automation that collect evidence and enforce controls
- `local-automation/`: scripts downloaded as a plain copy and run on a work machine, with output written outside the repo
- `vendor-risk-management/` — vendor reviews, questionnaires, and third-party risk artifacts

## Roadmap

- Risk assessment case study (fictional company): asset inventory, threat modeling, risk register with likelihood and impact scoring, POA&M
- Control mapping matrices: NIST 800-53 and NIST AI RMF mapped to SOC 2
- Compliance-as-code guardrails: Terraform and policy-as-code enforcing controls such as S3 encryption and IAM least privilege

## How AI is used here

AI is part of the workflow, with human accountability. AI prepares research, drafts, mappings, scripts, tests, and adversarial review. I decide scope, risk judgment, priorities, approvals, and merges. AI does not approve its own work.

The operating rules are in [AGENTS.md](AGENTS.md). Review findings are kept in [docs/reviews](docs/reviews/).

## How to use it

Each project folder has its own README with the scenario, scope, methodology, and lessons learned. Everything here is sanitized and generic: no client names, no real account data, no internal specifics.

## Tests

Run the offline test suites with synthetic fixtures:

```bash
python3 -m pytest -q compliance-automation/control-crosswalk/tests policies-and-standards/tests local-automation
```

Some local automation tests require optional cloud libraries. The scripts are read-only by design and write output outside this repository.

## License and sources

Original code and documentation are available under the MIT License. Framework identifiers, mappings, and third-party material remain subject to their owners' terms. Source and license notes are in `compliance-automation/control-crosswalk/data/sources/sources.yaml` and `local-automation/grc-findings/THIRD_PARTY_NOTICES.md`.
