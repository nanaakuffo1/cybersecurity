# Tools Worked With and Explored

A working list of security, GRC, cloud, and engineering tools I have used or explored. Tools are separated by depth so the list stays accurate: worked with means hands-on use, explored means studied, vetted, or evaluated without claiming production experience.

## Worked with

### Security platforms

- Snyk: dependency and code security findings, remediation tracking.
- Tenable.io: vulnerability scanning results, exposure review, and remediation follow-up.
- Splunk: log search, security event review, and monitoring evidence.
- Graylog: log collection, search, and alert review.
- Wazuh: SIEM and host monitoring, alert review, and security event analysis.
- Fortinet suite: FortiSIEM and FortiAnalyzer for security event monitoring, log analysis, and investigation.
- Cisco Firepower: firewall policy review, intrusion events, and network security monitoring.

### Cloud and identity

- AWS: IAM evidence, CloudTrail, GuardDuty, and AWS Config review.
- Microsoft Azure: cloud resource and identity review.
- Microsoft Entra ID: user, group, role, and access review.
- Microsoft Graph API: Entra ID audit evidence collection.
- GraphQL API audits: API access and authorization review.

### Engineering and evidence automation

- Python: evidence collection, control mapping, and reporting automation.
- PowerShell: administration and audit data collection.
- Terraform: infrastructure as code review and change evidence.
- GitHub: versioned policies, control crosswalks, repositories, and review workflow.
- Bitbucket: source control and build pipeline review.

### GRC platforms

- Archer Engage: GRC workflows, risk and compliance records, and reporting.
- OpenLane: GRC evidence, controls, and compliance workflow management.

### GRC work products

- Risk registers and POA&M tracking.
- Third-party risk assessments and customer trust reviews.
- Security questionnaires, including HECVAT-style vendor assessments.
- Control crosswalks across NIST SP 800-53, SOC 2, TX-RAMP, and GovRAMP readiness requirements.

## Explored

### Policy as code and infrastructure security

- Open Policy Agent: policy decisions for infrastructure, APIs, and CI/CD gates.
- Conftest: policy checks against Terraform plans and configuration files.
- Checkov: infrastructure as code misconfiguration scanning.
- Semgrep: static analysis and custom security rules.
- Kyverno: Kubernetes policy management.
- HashiCorp Sentinel: Terraform policy enforcement.
- Cedar: authorization policy language.
- OpenTofu: open-source infrastructure as code fork of Terraform.
- OpenBao: open-source secrets management fork of Vault.

### AI security and governance testing

- Promptfoo: LLM evaluation and prompt testing.
- garak: LLM vulnerability scanning.
- SkillSpector: pre-install scanning for agent skills and MCP packages.
- Cisco MCP Scanner: MCP server security checks.
- Snyk Agent Scan: agent and MCP configuration risk review, sandbox use only.

### Observability and platform tools reviewed

- Grafana: dashboards and visualization.
- Loki: log aggregation.
- OpenTelemetry: traces, metrics, and logs instrumentation standard.
- Podman: daemonless, rootless containers.
- Cilium: Kubernetes network policy and observability.
- Argo CD: GitOps deployment for Kubernetes.

## How I evaluate a tool

- What evidence does it produce, and can that evidence be traced to a control?
- Does it reduce manual work, or only move the manual work somewhere else?
- What access does it need, and can that access stay read-only?
- What happens when it fails, and who is accountable for the decision it informs?
