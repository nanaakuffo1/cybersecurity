# Compliance Automation

Automation that collects evidence and enforces controls. Scripts and code that turn manual compliance work into repeatable, auditable runs.

Each project here has its own README with the scenario, scope, methodology, and lessons learned.

## Projects

- [IAM Quarterly Access Audit](iam-quarterly-audit/) — quarterly Entra ID and AWS IAM access audit, with evidence scripts and a control mapping.
- [GRC Evidence Engineering](grc-evidence-pipeline/) — a GitHub Actions pipeline that validates controls, collects immutable audit evidence, and maps results to SOC 2 and NIST 800-53.
- [Control Readiness Crosswalk](control-crosswalk/) - one readiness register in NIST 800-53 r5, rolled up to ISO 27001:2022, NIST CSF 2.0, 800-171 r3, PCI DSS 4.0.1, CIS v8.1, HIPAA, and common questionnaires (CAIQ, SIG, HECVAT, FedRAMP), with a source and basis for every mapping.
