# Entra ID Evidence Export (local run)

Read-only export of Entra ID access evidence. This is the local-run version of `02-Export-EntraUsers.ps1` and `03-Export-EntraMfaAndRoles.ps1` in the [IAM Quarterly Access Audit](../../compliance-automation/iam-quarterly-audit/) runbook, combined into one script with a required output path. The runbook scripts are unchanged.

## What it exports

- `entra-users.csv`: all users with last interactive and non-interactive sign-in
- `entra-mfa-registration.csv`: MFA registration per user
- `ca-policies-all.json`: all Conditional Access policies
- `ca-group-<id>.csv`: members of each group a Conditional Access policy includes
- `entra-admin-roles.csv`: members of every activated directory role
- `summary.json` and `manifest-sha256.txt`

## Permissions

Microsoft Graph delegated scopes, all read-only: `User.Read.All`, `AuditLog.Read.All`, `Group.Read.All`, `Directory.Read.All`, `Policy.Read.All`, `UserAuthenticationMethod.Read.All`. Sign-in activity needs Entra ID P1 or higher. If the Graph app already holds write scopes from an earlier consent, the script warns so it can be recorded as a finding.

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

## Status

Not yet run against any tenant. Not yet parsed by PowerShell in CI (the build environment had no PowerShell); run `Get-Help .\Export-EntraIdEvidence.ps1` once locally to confirm it parses before the first real run.
