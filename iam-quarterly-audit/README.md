# Quarterly IAM Access Audit: Entra ID and AWS (Manual Process)

A step-by-step manual process for running a quarterly user access review across Microsoft Entra ID and AWS. It produces audit evidence for SOC 2 (CC6.1, CC6.2, CC6.3) and NIST SP 800-53 (AC-2, AC-6, IA-2, IA-5, PS-4).

**Owner:** Security and Compliance · **Audience:** Anyone running or supporting a quarterly user access review · **Frequency:** Quarterly

## What is in this repo

- `README.md`, the full audit guide (this file)
- `scripts/`, the PowerShell used to collect Entra ID evidence through Microsoft Graph (read-only scopes only)
- `controls/iam-audit-control-mapping.csv`, the check list with pass criteria and SOC 2 / NIST SP 800-53 Rev. 5 mapping

## How to use it

Work through the guide in order, one quarter at a time. Collect evidence early: CloudTrail Event history only keeps 90 days. Use read-only access throughout, hash every evidence file with SHA-256, and never edit a raw export.

> Control descriptions in this guide are paraphrased. Cite the official AICPA and NIST text in formal publications.

# 1. What this audit is and why we do it

Every quarter we check that only the right people can access our systems, with the right protection, and that people who have left no longer have access. The audit produces evidence for **SOC 2** (CC6.1, CC6.2, CC6.3) and **NIST SP 800-53** (AC-2, AC-6, IA-2, IA-5, PS-4).

**Systems in scope**

| System | What we review |
|---|---|
| Microsoft Entra ID (the identity provider) | Users, guests, MFA policy coverage, admin roles, sign-in activity |
| AWS IAM Identity Center (SSO) | Who has which permission set in which AWS account |
| AWS IAM, every in-scope account | Root account, IAM users, access keys, password policy, CloudTrail |
| HR records | Current employees, contractors, terminations |

**What you will produce**

1. A quarter evidence folder with every raw export, named consistently and logged with a SHA-256 hash.
2. The audit report workbook: dashboard, results by control, findings, open items, evidence log.
3. Tickets for every Fail, each with an owner and due date (Jira is the example used here; use your own ticketing system).
4. A sign-off record once owners have responded.

**Golden rules**

- **Read-only, always.** Use the **SecurityAuditor** or **ReadOnlyAccess** role in AWS and read-only Graph scopes in Entra. Never use AdministratorAccess for audit work, even if you have it.
- **Never edit raw evidence.** Save exports exactly as downloaded (rename only). Analysis happens in the report workbook.
- **Every screenshot must show the account, the region, the filter, and the result** in one image.
- **An empty result is still evidence.** Screenshot it.
- **Claims are not evidence.** If someone says "that is blocked" or "we handle that in Entra", find the record that proves it.

# 2. Timeline

CloudTrail Event history only keeps **90 days**, so collect AWS evidence early.

| Week | Activities |
|---|---|
| Week 1 | Set up the folder, confirm scope, send requests to HR, the admin and the Identity Center report owner, collect Entra evidence |
| Week 2 | Collect AWS evidence for every account (about 15 to 20 minutes per account) |
| Week 3 | Test, write findings, build the report |
| Week 4 | Review with owners, open tickets, publish to your documentation space, sign off |

# 3. Before you start: access and tools

**Access you need** (request through the helpdesk; allow a few days)

| System | Access | Notes |
|---|---|---|
| Entra ID | Global Reader (or Security Reader plus Reports Reader) | Admin consent is required for Microsoft Graph PowerShell read scopes |
| AWS | **SecurityAuditor** in every in-scope account (ReadOnlyAccess where SecurityAuditor is not available) | Ask the admin to add SecurityAuditor anywhere it is missing |
| Source control / CI system that holds the access report job (if used) | **Read only** | The job owner runs the Identity Center access report; you download the result. Do not request write access (separation of duties) |
| Jira and Confluence | Create issues and pages in the audit project and space | |

**Tools**

- Windows PowerShell 5.1 or PowerShell 7
- Microsoft Graph PowerShell modules (installation steps in Step 4)
- Excel
- A web browser for the AWS console

# 4. Folder structure and file naming

Use this layout in your team's shared storage (for example a SharePoint or OneDrive audit folder):

| Folder | Contents |
|---|---|
| `IAM\<YYYY>_Q<n>\` | Raw evidence only, plus the evidence checklist |
| `IAM\IAM Reports\<YYYY>_Q<n>\` | The report workbook and working papers |
| `IAM\aws-account-scope_<date>.png` | Standing copy of the AWS account and role list |

**File names** (use the account ID, not the account name, and the date you collected the file)

| Evidence | File name |
|---|---|
| AWS credential report | `cred-report-<accountId>_<date>.csv` |
| CloudTrail root lookup | `cloudtrail-root_<accountId>_<date>.png` or `.csv` |
| CloudTrail key creation lookup | `cloudtrail-createaccesskey_<accountId>_<date>.csv` or `.png` |
| CloudTrail trails list | `cloudtrail-trails_<accountId>_<date>.png` |
| IAM password policy | `iam-password-policy_<accountId>_<date>.png` |
| Entra exports | `entra-users_<date>.csv`, `entra-mfa-registration_<date>.csv`, `entra-admin-roles_<date>.csv`, `ca-policies-all_<date>.json`, `mfa-group-<groupId>_<date>.csv` |
| HR roster | `hr-roster_<date>.xlsx` (never overwrite an earlier version; save a new dated file) |
| Identity Center report | `identity-center-roles_<date>.csv` |
| Account scope | `aws-account-scope_<date>.png` |

If you collect something in the wrong place (for example the wrong AWS region), keep it but mark it in the name, such as `cloudtrail-root-useast2_<accountId>_<date>.png`, and note in the evidence log that it is not valid evidence.

# 5. Step-by-step procedure

## Step 1. Set up the quarter

1. Create `IAM\<YYYY>_Q<n>\` and `IAM\IAM Reports\<YYYY>_Q<n>\`.
2. Copy last quarter's evidence checklist into the new evidence folder and reset every status.
3. Create the audit epic or tasks in your ticketing system (setup, information requests, Entra testing, AWS testing, consolidate, review with Security, report and publish, remediation tickets, retest, sign-off).

## Step 2. Confirm the scope

1. Sign in to the **AWS access portal** (the SSO start page).
2. Expand every account and screenshot the list of accounts and the roles you have in each.
3. Save it as `aws-account-scope_<date>.png` in the evidence folder and in `IAM\`.
4. For each account, click it and note the **account ID**. Record name, ID and the role you will use in the checklist.
5. Note any account where **SecurityAuditor is missing** and request it. Use ReadOnlyAccess there in the meantime.
6. Compare the list with last quarter. New or removed accounts must be explained.

## Step 3. Send information requests (do this on day one)

Send one message to each group so their answers arrive while you collect evidence.

| Send to | Request |
|---|---|
| HR | Current roster **including contractors**, with worker type, sponsor and contract end date; list of terminations this quarter **with termination dates** |
| Admin | Approved admin list (Entra roles and AWS admin access) with approver and date; the policy that blocks long-lived access key creation (for example an SCP); on-prem AD password policy; owners of service and shared accounts; written password standard |
| Identity Center report owner | Produce the list of users, accounts and permission sets granted through IAM Identity Center (from your automation, or via the Identity Center console / `aws sso-admin list-account-assignments`). If it comes from a pipeline, record the run number and download the output yourself |

Log who sent each file and when. It becomes part of the evidence trail.

## Step 4. Collect Entra ID evidence

**4a. One-time PowerShell setup**

Run these in PowerShell. If anything turns red, see "Troubleshooting PowerShell" in section 8.

```powershell
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Install-Module PowerShellGet -Scope CurrentUser -Force -AllowClobber
```

Close PowerShell, open a new window, then:

```powershell
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
Install-Module Microsoft.Graph.Authentication, Microsoft.Graph.Users, Microsoft.Graph.Groups, Microsoft.Graph.Identity.SignIns, Microsoft.Graph.Identity.DirectoryManagement, Microsoft.Graph.Reports -Scope CurrentUser
```

Answer **A** (Yes to All) to the trust prompts.

The same commands are in `scripts/01-Setup-Graph.ps1`.

**4b. Connect (every quarter)**

```powershell
Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned
cd "<path to>\IAM\<YYYY>_Q<n>"
Connect-MgGraph -Scopes User.Read.All,AuditLog.Read.All,Group.Read.All,Directory.Read.All,Policy.Read.All,UserAuthenticationMethod.Read.All
(Get-MgContext).Scopes
```

Check the scope list. If it includes **write** scopes (anything with ReadWrite or FullControl), they were consented earlier for the Graph app. Our script only reads, but record this as a finding to review.

**4c. Export users (the key file)**

```powershell
$d = Get-Date -Format yyyy-MM-dd
Get-MgUser -All -Property id,displayName,userPrincipalName,userType,accountEnabled,createdDateTime,signInActivity,employeeId,employeeType,jobTitle,department,companyName,onPremisesSyncEnabled |
  Select id,displayName,userPrincipalName,userType,accountEnabled,createdDateTime,employeeId,employeeType,jobTitle,department,companyName,onPremisesSyncEnabled,
    @{n='lastSignIn';e={$_.SignInActivity.LastSignInDateTime}},
    @{n='lastNonInteractiveSignIn';e={$_.SignInActivity.LastNonInteractiveSignInDateTime}} |
  Export-Csv "entra-users_$d.csv" -NoTypeInformation
$u = Import-Csv "entra-users_$d.csv"; "$($u.Count) users; $(($u | ? lastSignIn).Count) with lastSignIn"
```

If the second number is **0**, sign-in data is missing (AuditLog.Read.All was not consented, or the tenant lacks Entra ID P1). Stop and fix this before continuing.

The same commands are in `scripts/02-Export-EntraUsers.ps1`.

**4d. Export MFA registration, policy groups, Conditional Access and admin roles**

```powershell
Get-MgReportAuthenticationMethodUserRegistrationDetail -All |
  Select Id,UserPrincipalName,UserType,IsAdmin,IsMfaRegistered,@{n='MethodsRegistered';e={$_.MethodsRegistered -join ';'}} |
  Export-Csv "entra-mfa-registration_$d.csv" -NoTypeInformation

$pol = Get-MgIdentityConditionalAccessPolicy -All
$pol | ConvertTo-Json -Depth 10 | Out-File "ca-policies-all_$d.json" -Encoding utf8
foreach ($g in ($pol | % { $_.Conditions.Users.IncludeGroups } | Sort -Unique)) {
  $name = (Get-MgGroup -GroupId $g).DisplayName
  Get-MgGroupMember -GroupId $g -All |
    Select @{n='group';e={$name}},id,@{n='upn';e={$_.AdditionalProperties.userPrincipalName}},@{n='type';e={$_.AdditionalProperties.'@odata.type'}} |
    Export-Csv "mfa-group-${g}_$d.csv" -NoTypeInformation
}

Get-MgDirectoryRole -All | % {
  $r = $_.DisplayName
  Get-MgDirectoryRoleMember -DirectoryRoleId $_.Id -All |
    Select @{n='role';e={$r}},id,@{n='upn';e={$_.AdditionalProperties.userPrincipalName}}
} | Export-Csv "entra-admin-roles_$d.csv" -NoTypeInformation

Get-ChildItem *_$d.* | Select Name, Length
Disconnect-MgGraph
```

The same commands are in `scripts/03-Export-EntraMfaAndRoles.ps1`.

**4e. Screenshots**

- Entra admin center, Protection, **Conditional Access**, Policies: screenshot the list with states.
- Entra password protection and authentication methods settings: screenshot.

**Always run `Disconnect-MgGraph` when finished.**

## Step 5. Collect AWS evidence (repeat for every account)

Sign in through the AWS access portal with **SecurityAuditor** (or ReadOnlyAccess if that is all the account offers). Before each step, check the **account name and ID** and the **region** in the top-right corner.

> **Region rule:** root sign-ins and IAM changes are recorded in **US East (N. Virginia) us-east-1**. Every CloudTrail lookup must be run in N. Virginia. A lookup in Ohio or Oregon returns nothing and proves nothing.

**5a. Credential report**

1. IAM, Access reports, **Credential report**.
2. Click **Download credential report** (if it is still generating, wait a few seconds and click again).
3. Rename to `cred-report-<accountId>_<date>.csv`.

This one file covers root MFA, root keys, root last use, console users, MFA, inactivity and access key age.

**5b. CloudTrail root activity**

1. CloudTrail, **Event history**, region **N. Virginia**.
2. Lookup attribute **User name**, value `root`, range **Last 90 days**.
3. If empty, take a full screenshot (account, region, filter and "No matches" visible). If not empty, **Download events, CSV**.
4. Save as `cloudtrail-root_<accountId>_<date>`.

**5c. CloudTrail access key creation**

1. Same page, lookup attribute **Event name**, value `CreateAccessKey`.
2. Download the CSV (the Resources column shows which IAM user each key was created for). Screenshot if empty.
3. Save as `cloudtrail-createaccesskey_<accountId>_<date>`.
4. Optional but useful: repeat with `CreateUser`.

**5d. Trails**

1. CloudTrail, **Trails**. Screenshot the list (any region shows all trails).
2. For each important trail, open it and screenshot **Trail logging: Logging** and **Last log file delivered**.
3. "No trails" means the account only has the 90-day Event history. Record it.

**5e. IAM password policy**

1. IAM, **Account settings**. Screenshot the Password policy section.
2. "Default password policy" (8 characters, never expires) means no custom policy is set.

**5f. Log it**

Add every file to the evidence log in the checklist: date, file name, how it was obtained (console path, account, role, region, filter), who collected it, SHA-256 hash. To get a hash in PowerShell: `Get-FileHash .\<file> -Algorithm SHA256`.

## Step 6. Test the evidence

Open each export in Excel (use Data, Filter) and apply the checks below. Use the audit date (the day you collected the evidence) and a **90-day** threshold unless the policy says otherwise.

### 6a. Entra ID tests

| Check | How to test | Fails when |
|---|---|---|
| MFA coverage | In `ca-policies-all.json`, find enabled policies with grant **mfa** and applications **All**. Note the groups they include and any excluded users. Compare the members of those groups (`mfa-group-*.csv`) with enabled users in `entra-users.csv` | An enabled employee, contractor or **admin** is not in a covered group, or an admin is explicitly excluded. Guests and shared accounts that sign in without coverage are Needs Review |
| Inactive members | Filter `entra-users.csv`: UserType Member, AccountEnabled True. Take the later of lastSignIn and lastNonInteractiveSignIn | Last sign-in older than 90 days. Never signed in and created over 90 days ago is Needs Review (often rooms and shared mailboxes; their sign-in should be blocked) |
| Stale guests | Filter UserType Guest, enabled | Inactive 90+ days, or invited 90+ days ago and never signed in |
| Admin roles | `entra-admin-roles.csv`, compare with the approved admin list | Role holder not approved; generic or shared admin accounts (for example "M365-Admin" or "Tenant-Admin"); dormant admins; disabled accounts still holding roles |
| HR reconciliation | Compare enabled company member accounts with the HR roster by first and last name. Use known nicknames (Bill and William, Bob and Robert) | An enabled person is not on the roster; a contractor is past their end date. Last-name-only matches go to HR to confirm |
| Leavers | Compare the HR termination list with disabled accounts | A leaver is still enabled, or was disabled after their termination date |

Note: Entra last sign-in includes **failed** attempts, so activity on a disabled account may only be blocked attempts.

### 6b. AWS tests (per account, from the credential report)

The credential report has one row per IAM user plus a `<root_account>` row. Useful columns: `password_enabled`, `password_last_used`, `mfa_active`, `access_key_N_active`, `access_key_N_last_rotated`, `access_key_N_last_used_date`.

| Check | How to test | Fails when |
|---|---|---|
| Root MFA | `<root_account>` row, `mfa_active` | `false` (High) |
| Root keys | `<root_account>` row, `access_key_1/2_last_rotated` | Any date present, even if the key is inactive |
| Root use | Root CloudTrail lookup and `password_last_used` on the root row | Any root activity in the last 90 days without an approved reason |
| Console users without MFA | Filter `password_enabled` = true | `mfa_active` = false |
| Inactive IAM users | Latest of password_last_used and each active key's last_used_date | Older than 90 days, or never used and created over 90 days ago |
| Key rotation | For active keys, `last_rotated` | Older than 90 days |
| Unused keys | Active keys older than 90 days | `last_used_date` is N/A or older than 90 days |
| Key creation | CreateAccessKey CSV | Any successful event created by a person this quarter (Fail). Events by automation are Needs Review. AccessDenied events show the block works for that user |
| Unknown or former people | Match console users (and personal IAM users named after people) to Entra and HR | No Entra account, disabled in Entra, or not on the HR roster |
| Central identity | Count IAM users with `password_enabled` = true | People sign in with IAM users instead of SSO (Needs Review). Remember: disabling someone in Entra does **not** remove their IAM user |
| Password policy | Password policy screenshot | Weaker than the organization's standard (example baseline: 14 characters, complexity, expiry or NIST 800-63B rules, reuse prevention 24), or AWS default where console users exist |
| Logging (observation) | Trails screenshots | No trail, or trail not logging |

### 6c. Least privilege (Identity Center)

When `identity-center-roles.csv` arrives, list everyone with **AdministratorAccess** (or other admin permission sets) in each account and compare with the approved admin list. Anyone not approved is a Fail. Until it arrives, mark the check **Pending**.

## Step 7. Record findings in the report workbook

Use last quarter's report as the template. For every finding record:

| Field | Guidance |
|---|---|
| ID | E-xx for Entra, A-xx for AWS, X-xx for both |
| Status | **Pass** criterion met; **Fail** not met; **Needs Review** an exception that needs an owner's explanation or missing input; **Pending** evidence not received |
| Severity | **High**: privileged access without MFA, root issues, people who have left with access, uncontrolled key creation. **Medium**: inactive users and keys, stale guests, policy gaps. **Low**: housekeeping (inactive root keys, unused resource mailboxes) |
| Affected identities | Names and accounts, not just counts. Owners need to know exactly who |
| Controls | SOC 2 and NIST mapping (see Appendix A) |
| Recommendation | Specific action |
| Evidence | File name(s) from the evidence log |
| Owner, Due date, Jira, Response | Left for owners to complete |

**Accepted exceptions (allowlist).** If something fails a check but is formally accepted (for example a documented break-glass admin account, or Entra Connect sync accounts that never sign in), record it in the exceptions list with an **owner, reason and expiry date**. Mark it Accepted, not Pass. It must be reviewed again when it expires.

**Open items.** Anything you need from someone else goes on the Open Items tab, addressed to a named person, with a Response column.

## Step 8. Review with owners

1. Share the draft with the security lead first. Correct anything that is a misunderstanding (for example an approved break-glass account).
2. Send the workbook to the admin, HR and the Identity Center report owner. Ask them to answer Open Items and fill the yellow columns.
3. Update statuses from their answers. Keep their responses in the workbook as evidence.

## Step 9. Publish and raise tickets

1. Publish the final report to your documentation space (for example Confluence) (summary, results by control, findings), with the workbook attached.
2. Open a ticket (for example in Jira) for every Fail with an owner, due date, the finding ID and a link to the report. High severity fixes are due within 30 days unless agreed otherwise.

## Step 10. Retest, sign off and archive

1. Retest fixed items and record the retest evidence and date.
2. Collect sign-off from the security lead (name, date, scope, any accepted exceptions).
3. Confirm the evidence folder is complete and the evidence log hashes match.
4. Start next quarter's checklist with any carried-over items.

# 6. Quarterly checklist

- [ ] Quarter folders created; checklist copied and reset
- [ ] AWS scope screenshot saved; account IDs and roles recorded
- [ ] Requests sent to HR, the admin and the Identity Center report owner
- [ ] Entra exports complete (users with sign-in data, MFA registration, CA policies, policy groups, admin roles); Graph disconnected
- [ ] For every AWS account: credential report, root lookup (us-east-1), CreateAccessKey lookup (us-east-1), trails, password policy
- [ ] Evidence log complete with hashes
- [ ] HR roster (with contractors) and terminations received
- [ ] Identity Center report and approved admin list received
- [ ] All tests run; findings recorded with names, severity, controls
- [ ] Draft reviewed with the security lead
- [ ] Owners responded to Open Items
- [ ] Report published to Confluence; Jira tickets opened for every Fail
- [ ] Retests done; sign-off recorded; folder archived

# 7. Common mistakes (learned the hard way)

| Mistake | Avoid it by |
|---|---|
| Running CloudTrail lookups in the wrong region | Always switch to **N. Virginia** first and keep the region visible in screenshots |
| Waiting too long to collect CloudTrail | Event history only keeps 90 days. Collect in week 2 at the latest |
| Downloading unfiltered event history (very large file, wrong data) | Set the lookup attribute and value before downloading |
| Treating "it is blocked" as evidence | Test it in CloudTrail. Admin roles often bypass the intended block |
| Assuming Entra controls everything | Standalone IAM users sign in outside Entra and keep working after someone is disabled in Entra |
| Overwriting the HR roster | Save each version with a date in the file name |
| Guessing what an account is from its name | Record it as "presumed" until the owner confirms |
| Leaving the Graph session open | Run `Disconnect-MgGraph` |
| Using admin roles to "save time" | Only SecurityAuditor or ReadOnlyAccess. Disclose any admin access the auditor holds |

# 8. Troubleshooting PowerShell

| Symptom | Fix |
|---|---|
| "Untrusted repository" prompt | Answer **A** (Yes to All) |
| `Package failed to download` / `Source location ... is not valid` | Run the TLS 1.2 line, update PowerShellGet, close and reopen PowerShell |
| `running scripts is disabled on this system` | `Set-ExecutionPolicy -Scope Process -ExecutionPolicy RemoteSigned` (this window only). If a group policy blocks it, contact IT |
| Prompt shows `>>` and nothing happens | PowerShell is waiting for more input. Press **Enter** on an empty line |
| `A positional parameter cannot be found` after `cd` | Remove stray characters after the closing quote |
| `Need admin approval` at sign-in | An Entra admin must consent to the read scopes for Microsoft Graph Command Line Tools |
| `lastSignIn` column is empty | AuditLog.Read.All not consented, or no Entra ID P1 licence |
| JSON file will not open in another tool | It was saved as UTF-16; re-export with `-Encoding utf8` |

# Appendix A. Criteria and control mapping

The same mapping is in `controls/iam-audit-control-mapping.csv`.

| # | Check | Pass criterion | SOC 2 | NIST SP 800-53 Rev. 5 |
|---|---|---|---|---|
| 1 | MFA for all users | Every enabled user who can sign in is required to use MFA | CC6.1 | IA-2, IA-2(1), IA-2(2) |
| 2 | Root account protected | Root MFA on; no root access keys | CC6.1 | IA-2(1), AC-6 |
| 3 | No recent root use | No root activity in 90 days without approval | CC6.1 | AC-2, AC-6 |
| 4 | Inactive users | No enabled account inactive 90+ days | CC6.2 | AC-2(3) |
| 5 | Inactive access keys | No active key unused 90+ days | CC6.2 | AC-2(3), IA-5 |
| 6 | Key rotation | No active key older than 90 days | CC6.1 | IA-5 |
| 7 | Long-lived key creation blocked | No new access keys created by people | CC6.1, CC6.3 | IA-5, AC-6 |
| 8 | Password policy | Meets the organization's password standard | CC6.1 | IA-5(1) |
| 9 | Least privilege | Admin access only for approved people; no shared admin accounts | CC6.3 | AC-6, AC-6(5) |
| 10 | Terminated users | Every enabled identity maps to a current employee or approved contractor | CC6.2 | PS-4, AC-2 |
| 11 | Accounts have owners | Service and shared accounts have a named owner | CC6.2 | AC-2 |
| 12 | Central identity | People sign in through Entra and SSO, not IAM users | CC6.1, CC6.2 | AC-2, IA-2 |
| 13 | Auditor independence | Auditor uses read-only access; other access disclosed | CC6.3 | AC-6 |
| obs. | CloudTrail logging | A trail exists and is logging | CC7.2 | AU-2, AU-11 |

# Appendix B. Glossary

| Term | Meaning |
|---|---|
| Credential report | AWS CSV listing every IAM user and the root account with password, MFA and access key details |
| Root account | The original owner account of an AWS account; full control, should never be used day to day |
| Access key | A long-lived credential for programmatic AWS access; should be rotated or replaced by roles |
| Conditional Access | Entra policies that require conditions such as MFA before sign-in |
| Break-glass account | An emergency admin account kept outside normal policies, vaulted, alerted on, and documented as an accepted exception |
| Accepted exception (allowlist) | A known item that fails a check but is formally accepted, with an owner, reason and expiry |
| Evidence log | List of every evidence file with source, collector, date and SHA-256 hash |
| SCP | Service Control Policy: an AWS Organizations guardrail that can block actions such as creating access keys |
