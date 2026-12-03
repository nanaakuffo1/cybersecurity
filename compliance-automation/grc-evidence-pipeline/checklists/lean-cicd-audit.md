# Lean CI/CD Audit Checklist

A short, high-signal checklist for auditing a CI/CD pipeline. Each row maps
to a control in `controls/` and to a step in the workflow. Use it when
reviewing a pipeline, and let the workflow enforce it on every run.

- [ ] **Change Control.** Are direct pushes to main blocked, and do merges require peer review and a linked issue or Jira ticket?
  - SOC 2 CC8.1, NIST CM-3
- [ ] **Least Privilege and Secrets.** Are pipeline credentials stored as masked secrets or OIDC instead of hardcoded keys?
  - SOC 2 CC6.1, NIST AC-6, IA-5
- [ ] **Build Integrity.** Do steps run in pinned, immutable actions (commit SHA) and pinned base images (@sha256 digests rather than :latest)?
  - SOC 2 CC7.1, NIST CM-2, SA-11
- [ ] **Environment Separation.** Are production deployments restricted to protected branches and gated by manual approval or environment protection rules?
  - SOC 2 CC6.1, CC8.1, NIST CM-5
- [ ] **Tamper-Evident Logging.** Are pipeline logs, scan outputs, and evidence bundles exported to read-only storage with retention matching the audit window?
  - SOC 2 CC7.2, NIST AU-2, AU-9
