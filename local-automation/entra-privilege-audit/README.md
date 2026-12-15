# Entra ID Privileged Access Review (offline)

Pack v1.0. Phase 1, gaps 1 and 12.

Compares who holds an Entra ID directory role against an approved access list that you keep, and reports what does not match. It reads the output of [entra-id-evidence](../entra-id-evidence/) and makes no network calls, so it needs no credentials and cannot change anything in a tenant.

## Checks

| Check | What it finds | Severity |
|---|---|---|
| EPA-01 | Role holder not on the approved list | Critical for a high-impact role, else High |
| EPA-02 | Approval past its `expires_on` date | High for a high-impact role, else Medium |
| EPA-03 | Approved entry with no active assignment (stale list, or a PIM eligible assignment) | Info |
| EPA-04 | Privileged user with no MFA method registered | Critical for a high-impact role, else High |
| EPA-05 | Privileged user with no sign-in in `--inactive-days` (default 45) | Medium |
| EPA-06 | Disabled account still holds a role | Medium |
| EPA-07 | Guest account holds a role | Critical for a high-impact role, else High |
| EPA-08 | Global Administrator count outside 2 to 4 (Microsoft guidance: at least two break-glass accounts, fewer than five) | Medium |
| EPA-09 | Group or service principal holds a role | Medium for a high-impact role, else Low |
| EPA-10 | Evidence gap: a check could not run because a file or sign-in data was missing | Info |

High-impact roles are listed in `CRITICAL_ROLES` in the script. Each finding carries NIST 800-53 r5 and SOC 2 control IDs (AC-2, AC-2(3), AC-6(5), AC-6(7), IA-2(1); CC6.1 to CC6.3).

A break-glass account will usually trip EPA-05, because it should not be used. That is expected: record it as accepted with the reason, do not "fix" it by signing in.

## Approved access list

A CSV you keep outside this repo, in the same approved location as your evidence. Columns:

| Column | Required | Meaning |
|---|---|---|
| `role` | yes | Role display name, exactly as Entra shows it (for example `Global Administrator`) |
| `upn` | yes | User principal name, or the object id for a group or service principal |
| `approved_by`, `approved_on`, `reference` | no | Who approved, when, and the ticket or change record |
| `expires_on` | no | `YYYY-MM-DD`. Blank means no expiry |

See [tests/fixtures/approved-access.csv](tests/fixtures/approved-access.csv) for the shape (synthetic data).

## Run

```bash
# 1. Export evidence first (PowerShell, read-only Graph scopes, interactive sign-in)
pwsh ../entra-id-evidence/Export-EntraIdEvidence.ps1 -OutputPath ~/phase1-evidence

# 2. Review privileged access against your list (Python 3.10+, standard library only)
python3 entra_privilege_audit.py \
  --evidence ~/phase1-evidence/entra-id-evidence_<timestamp> \
  --approved ~/phase1-evidence/approved-access.csv \
  --output-path ~/phase1-evidence
```

Output goes to a new `entra-privilege-audit_<timestamp>/` folder: `privilege-findings.csv`, `privileged-roster.csv` (every role assignment with MFA, sign-in, and approval state), `summary.json`, and `manifest-sha256.txt`. The script refuses an output path inside this toolkit folder or inside any git working tree.

## Limits

- Active directory role assignments only. PIM eligible assignments are not exported yet, so an eligible-only admin shows as EPA-03 rather than as a role holder. Adding them needs `RoleEligibilitySchedule.Read.Directory` and Entra ID P2.
- Group-based role assignment: the group is reported (EPA-09), its members are not expanded.
- MFA is registration, not enforcement. A user can have a method registered and still not be challenged. Conditional Access coverage is a separate review.

## Tests

```bash
python3 -m unittest discover -s tests -v
```

Synthetic fixtures only (`*@lab.example`, made-up object ids).

## Status

Not yet run against any tenant. Tested only with synthetic fixtures.
