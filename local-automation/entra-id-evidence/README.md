# Entra ID Evidence Export (local run)

Read-only export of Entra ID access evidence. This is the local-run version of `02-Export-EntraUsers.ps1` and `03-Export-EntraMfaAndRoles.ps1` in the [IAM Quarterly Access Audit](../../compliance-automation/iam-quarterly-audit/) runbook, combined into one script with a required output path. The runbook scripts are unchanged.

## What it exports

- `entra-users.csv`: all users with last interactive and non-interactive sign-in
- `entra-mfa-registration.csv`: MFA registration per user
- `ca-policies-all.json`: all Conditional Access policies
- `ca-group-<id>.csv`: members of each group a Conditional Access policy includes
- `entra-admin-roles.csv`: members of every activated directory role, with member type (user, group, service principal)
- `summary.json` and `manifest-sha256.txt`

## Permissions

Microsoft Graph delegated scopes, all read-only: `User.Read.All`, `AuditLog.Read.All`, `Group.Read.All`, `Directory.Read.All`, `Policy.Read.All`, `UserAuthenticationMethod.Read.All`. Sign-in activity, the MFA registration report, and Conditional Access need Entra ID P1 or P2. On an Entra ID Free tenant those three steps are skipped with a warning and listed under `skipped_steps` in `summary.json`; the rest of the evidence is still collected. If the Graph app already holds write scopes from an earlier consent, the script warns so it can be recorded as a finding.

## Prerequisites

PowerShell 7 and the Microsoft Graph modules (one-time, see `01-Setup-Graph.ps1` in the runbook):

```powershell
Install-Module Microsoft.Graph.Authentication, Microsoft.Graph.Users, Microsoft.Graph.Groups, Microsoft.Graph.Identity.SignIns, Microsoft.Graph.Identity.DirectoryManagement, Microsoft.Graph.Reports -Scope CurrentUser
```

## Run

```powershell
.\Export-EntraIdEvidence.ps1 -OutputPath '<approved evidence folder>'
# More than one tenant:
.\Export-EntraIdEvidence.ps1 -OutputPath '<approved evidence folder>' -TenantId '<tenant id>'
```

The script stops before connecting if the output path is inside this toolkit folder or inside a git working tree. It always disconnects from Graph when it finishes or fails.

## Next step

Feed the run folder to [entra-privilege-audit](../entra-privilege-audit/) to compare role holders against your approved access list.

## Tests

```powershell
pwsh ./tests/Test-ExportOffline.ps1
```

Offline smoke test: stubs every Graph cmdlet with synthetic `*.example` data and runs the export as a P1/P2 tenant and as a Free tenant. Checks files, columns, skipped steps, the SHA-256 manifest, disconnect, and the output guard. No Graph modules or tenant needed.

## Status

Not yet run against any tenant. Dec 15, 2026: parsed and smoke-tested offline with PowerShell 7.7.1. The smoke test found and fixed two bugs: the manifest hashed its own half-written file, and a failed MFA report left an empty CSV behind.
