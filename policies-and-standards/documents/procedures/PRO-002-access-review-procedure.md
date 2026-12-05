---
id: PRO-002
type: procedure
title: Access Review Procedure
owner: Identity and Access Management Lead
approver: Chief Information Security Officer
version: 0.1.0
status: draft
effective_date: null
next_review_date: null
parent: POL-002
controls:
  - AC-2
  - AC-2(3)
  - AC-6(7)
change_log:
  - version: 0.1.0
    date: "2026-12-05"
    author: Identity and Access Management Lead
    summary: Starter template draft. Synthetic content for adoption.
---

# Access Review Procedure

Implements POL-002 statements 4.1, 4.3 and 4.6. This is how {{ORG_NAME}} confirms every quarter that access is still needed.

## 1. When to use it

Every quarter for user and privileged access, and after a reorganization or a merger.

## 2. Roles

| Role | Does |
| --- | --- |
| Identity and Access Management Lead | Pulls the access lists, sends them to reviewers, and tracks completion. |
| System owner | Confirms or revokes each account and role. |
| IT operations | Removes or changes access the reviewer revoked. |

## 3. Steps

1. Export the accounts, group memberships and role assignments for each in-scope system, using read-only access. Record the export date and a SHA-256 hash of each file.
2. Flag for attention: privileged roles, accounts with no sign-in in 90 days, accounts with no owner, and accounts of people who have left.
3. Send each system owner the list for their system with a due date 10 business days out.
4. The system owner marks each line keep, change or remove, and signs off.
5. IT operations makes the changes within five business days and records the ticket.
6. Re-export the access list and confirm every change took effect before closing the review.
7. Accounts inactive for 90 days with no owner response are disabled.

## 4. Records kept

The exports with their hashes, the signed-off review, the change tickets and the re-export. Kept for at least three years.
