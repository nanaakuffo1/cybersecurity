# Phase 1: test tenant setup and manual run guide

Pack v1.0 (GLOBAL.md, CYBERSECURITY-AGENT.md, SECURITY-AGENT.md, all v1.0, 2026-11-06). Written 2026-12-15.

Decisions Nana made on Dec 15, 2026: start Phase 1, test tenant first (not production Entra ID), manual runs first (no weekly schedule yet). This guide follows those three decisions. Nothing here touches a production tenant, and nothing is scheduled.

What you end with: an Entra ID evidence pull and a privileged access review that you ran yourself on a real tenant, findings you fixed in the portal, and a re-run that proves each fix (gap 9). That closes gaps 1 and 12 hands-on and gives the first grc-handson case study.

Time: about 2 to 3 hours the first time, most of it tenant setup.

## Step 1. Pick a test tenant path

Two paths. Both can cost nothing if you follow the notes, but neither is guaranteed: read the cost column before you click anything.

| | Path A: Microsoft 365 Developer Program E5 sandbox | Path B: new Entra ID tenant plus Entra ID P2 trial |
|---|---|---|
| Who qualifies | Visual Studio Professional or Enterprise **standard** subscribers (monthly subscriptions do not count), ISV Success or eligible AI Cloud Partner Program tiers, or Premier / Unified Support customers. Microsoft says other personal sign-ups may be refused, the check is automated, and there is no manual override. | Anyone with a Microsoft account. |
| Cost | Free. | Tenant on Entra ID Free: no charge. P2 trial: free for the trial period, then the license lapses unless you buy it. If you sign up through an Azure free account, Microsoft asks for a payment card for identity verification. |
| Licensing | E5 sandbox. Whether it includes Entra ID P2 is **unverified**: check **Entra admin center > Billing > Licenses** after setup. | Free tier on its own; P2 for the trial period. |
| Lifetime | Direct join: up to 90 days. Linked to a Visual Studio subscription: renewal terms not stated on Microsoft's page (**unverified**). | Tenant stays. Trial length is **unverified** (commonly 30 days); the license page shows the end date once active. |
| Sample users | Sandbox can come with sample users. | You create them (Step 2). |

**Recommendation:** try Path A first only if you already hold a qualifying Visual Studio subscription. Otherwise go straight to Path B.

What works on Entra ID Free if the P2 trial will not activate: the evidence pull still runs and exports users and role holders; sign-in activity, the MFA registration report, and Conditional Access are skipped with a warning (Microsoft requires P1 or P2 for those reports). The privileged access review still runs the approval, guest, disabled, Global Administrator count, and non-user checks, and marks the MFA and dormant checks as evidence gaps (EPA-10). That is a valid first run; the MFA check comes later.

### Path A steps

1. Go to the Microsoft 365 Developer Program page on learn.microsoft.com and choose **Join**. Sign in with the Microsoft account tied to your Visual Studio subscription.
2. Set up the **instant sandbox**. Pick a domain prefix (for example `nanalab`), an admin username, and a password you store only in your password manager.
3. Register MFA for the admin account when prompted.
4. Check **Billing > Licenses** and write down which licenses are listed (look for Entra ID P2 or Microsoft 365 E5).

If it says you do not qualify, stop and use Path B. Do not pay for a subscription to qualify without deciding that separately.

### Path B steps

1. If you already have any Azure or Entra account you control (personal, not work): sign in to the Entra admin center, open **Manage tenants > Create**, choose **Microsoft Entra ID**, name it (for example `Nana Lab`), and pick an initial domain such as `nanalab.onmicrosoft.com`.
   If you have none: sign up for an Azure free account with a personal Microsoft account; it creates a tenant for you. Read the sign-up page terms on charges before entering a card. Do not upgrade to pay-as-you-go. Create no Azure resources: Phase 1 needs none.
2. Sign in to the new tenant as its Global Administrator and register MFA (Microsoft Authenticator). New tenants usually have **security defaults** on, which require MFA registration; leave them on.
3. Optional, for the MFA and dormant checks: **Entra admin center > Billing > Licenses > All products > Try / Buy**, start the **Microsoft Entra ID P2** free trial, then assign the P2 license to every lab user. Put a calendar reminder 3 days before the trial ends. Do not add a payment method to keep it.

Write the **tenant ID** (Entra admin center > Overview) in your password manager or a local note. Never put it in the repo, a commit, or a chat.

## Step 2. Build a small synthetic lab population

In the test tenant only, in the portal, by hand. These are write actions in the lab, done by you, not by any script. Use made-up names only.

| User | Role | Set up so the review has something to find |
|---|---|---|
| your admin account | Global Administrator | MFA registered |
| `breakglass01` | Global Administrator | Long random password in your password manager, FIDO2 key or Authenticator; do not sign in again (it will show as dormant, which is correct) |
| `j.doe` | Global Administrator | **Leave off your approved list.** Do not register MFA |
| `helpdesk.lead` | User Administrator | MFA registered |
| `analyst` | Reports Reader | MFA registered |
| `old.admin` | Global Administrator | Then **Block sign-in** (disabled account that still holds a role) |
| `regular.user` | none | Control: should never appear in findings |

To assign a role: **Entra admin center > Users > (user) > Assigned roles > Add assignments**. If PIM is active (P2), choose **Active**, not Eligible: the evidence pull reads active assignments only.

Sign in once as `helpdesk.lead` and `analyst` (private browser window) so they have sign-in activity.

## Step 3. Write your approved access list

Create `approved-access.csv` in your evidence folder (outside every git repo), shaped like [the synthetic example](../../local-automation/entra-privilege-audit/tests/fixtures/approved-access.csv). Include you, `breakglass01`, `helpdesk.lead`, `analyst`, and `old.admin` with an `expires_on` date already in the past. Leave `j.doe` out. Add one entry for a user who does not exist (a stale entry).

This list is the control. In a real review it comes from the access request system and is signed off by the role owner.

## Step 4. Prepare your machine

Use your personal machine, not a work machine.

1. Install PowerShell 7 and Python 3.10 or later.
2. Install the Graph modules (one time, from `compliance-automation/iam-quarterly-audit/scripts/01-Setup-Graph.ps1`):
   ```powershell
   Install-Module Microsoft.Graph.Authentication, Microsoft.Graph.Users, Microsoft.Graph.Groups, Microsoft.Graph.Identity.SignIns, Microsoft.Graph.Identity.DirectoryManagement, Microsoft.Graph.Reports -Scope CurrentUser
   ```
3. Get the scripts: a fresh pull of `main` after this PR merges, or **Code > Download ZIP**.
4. Make an evidence folder outside the repo, for example `~/phase1-evidence`. Both scripts refuse to write inside the repo.
5. Optional sanity check before touching the tenant:
   ```powershell
   pwsh ./local-automation/entra-id-evidence/tests/Test-ExportOffline.ps1
   python3 -m unittest discover -s local-automation/entra-privilege-audit/tests
   ```

## Step 5. Run the evidence pull

```powershell
pwsh ./local-automation/entra-id-evidence/Export-EntraIdEvidence.ps1 -OutputPath ~/phase1-evidence -TenantId <test tenant id>
```

- A browser sign-in opens. Sign in as your lab admin.
- The first time, a consent screen lists the permissions. **Check every one ends in `.Read.All`** before you accept. Accepting is itself a change in the tenant (it records consent for the Microsoft Graph Command Line Tools app); note it in your run log.
- Warnings about P1 or P2 on a Free tenant are expected.
- The script disconnects from Graph when it finishes or fails.

## Step 6. Check the evidence by hand

Do not trust the export yet. Open `entra-admin-roles.csv` and compare it with **Entra admin center > Roles and administrators > Global Administrator > Assignments**. Same people? Then compare one user's MFA in `entra-mfa-registration.csv` with **Users > (user) > Authentication methods**. Write down what matched and what did not. This is the habit gap 9 asks for.

## Step 7. Run the privileged access review

```bash
python3 ./local-automation/entra-privilege-audit/entra_privilege_audit.py \
  --evidence ~/phase1-evidence/entra-id-evidence_<timestamp> \
  --approved ~/phase1-evidence/approved-access.csv \
  --output-path ~/phase1-evidence
```

Expected with the Step 2 population on a P2 tenant: EPA-01 and EPA-04 for `j.doe` (Critical), EPA-02 and EPA-06 for `old.admin`, EPA-03 for the stale entry, EPA-05 for `breakglass01`, EPA-08 only if you end up with 5 or more Global Administrators. If what you get differs, work out why before you fix anything: that is the real exercise.

## Step 8. Remediate, then re-test (gap 9)

For each finding, decide fix or accept, and record it in a simple log (finding, decision, who, date).

- `j.doe`: remove the Global Administrator role.
- `old.admin`: remove the role (the account stays blocked).
- Stale list entry: delete it from `approved-access.csv`.
- `breakglass01` dormant: accept, with the reason (break-glass by design).

Then run Step 5 and Step 7 again. A finding is closed only when the re-run no longer shows it. Keep both run folders: the before and after manifests are your evidence.

## Step 9. Wrap up

- Close PowerShell. Sign out of the portal.
- Keep evidence in `~/phase1-evidence` only. Nothing from it goes into any repo, including grc-handson.
- For the case study, write the story in your own words using the lab names above, with counts and the before and after, not screenshots that show the tenant ID or domain.
- If you used the P2 trial, decide before it ends whether to let it lapse (PIM eligible assignments are removed when P2 lapses; active assignments stay).

## Not in this guide, on purpose

- No production tenant. That needs a separate go-ahead.
- No GitHub Actions schedule. Automating comes after you have run it by hand and trust the output. Running unattended against Entra ID also needs an app registration with a certificate or workload identity federation, which is its own decision.
- No write scopes, ever, in either script.

## Open items and unverified facts

1. Whether you hold a qualifying Visual Studio subscription for Path A: unknown.
2. Whether the E5 developer sandbox includes Entra ID P2: unverified.
3. Entra ID P2 trial length and any card requirement: unverified; read the trial page before activating. Activation problems are commonly reported on Microsoft Q&A.
4. Entra ID P1 and P2 list prices: not quoted here. Check the Microsoft Entra pricing page if buying is ever on the table; that is your call.
5. PIM eligible assignments are not yet exported, so an eligible-only admin is not seen as a role holder.

## Sources

- [Join the Microsoft 365 Developer Program with Visual Studio](https://learn.microsoft.com/en-us/office/developer-program/join-with-visual-studio): qualifying Visual Studio subscriptions, 90-day sandbox on direct join. Page last updated 2026-10-26.
- [Microsoft Q&A: requirements for the developer sandbox](https://learn.microsoft.com/en-us/answers/questions/5771537/clarification-needed-on-requirements-for-ms-develo): qualifying programs, automated check, no manual override (answer dated 2026-02-11).
- [Microsoft Entra licensing](https://learn.microsoft.com/entra/fundamentals/licensing): Conditional Access needs P1; PIM needs P2; what happens when P2 lapses.
- [Authentication methods usage and insights](https://learn.microsoft.com/en-us/graph/api/resources/authenticationmethods-usage-insights-overview): reports need Entra ID P1 or P2.
- [Microsoft Q&A: activating the Entra ID P2 trial](https://learn.microsoft.com/en-us/answers/questions/1478912/how-do-i-activate-a-trial-entra-id-p2-license): activation path through Licenses > All products.
