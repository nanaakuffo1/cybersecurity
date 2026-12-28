---
id: POL-002
type: policy
title: Access Control Policy
owner: Chief Information Security Officer
approver: Chief Executive Officer
version: 0.3.0
status: draft
effective_date: null
next_review_date: null
parent: null
controls:
  - AC-1
  - AC-2
  - AC-3
  - AC-6
  - IA-2
change_log:
  - version: 0.3.0
    date: "2026-12-28"
    author: Chief Information Security Officer
    summary: Roll back access removal on termination to one business day, as in 0.1.0.
  - version: 0.2.0
    date: "2026-12-27"
    author: Chief Information Security Officer
    summary: Shorten access removal on termination to four hours.
  - version: 0.1.0
    date: "2026-12-05"
    author: Chief Information Security Officer
    summary: Starter template draft. Synthetic content for adoption.
---

# Access Control Policy

## 1. Purpose

This policy makes sure that only authorized people and services can reach {{ORG_NAME}} systems and data, with no more access than their role needs.

## 2. Scope

All user, privileged, service and third-party accounts on systems that hold {{ORG_NAME}} information, including cloud tenants and SaaS applications.

## 3. Roles and responsibilities

| Role | Responsibility |
| --- | --- |
| Chief Information Security Officer | Owns this policy and the access review program. |
| System owners | Approve access to their systems and complete access reviews on time. |
| Managers | Request access for their staff and confirm it is still needed. |
| IT operations | Provision, change and remove access as approved. |

## 4. Policy statements

4.1 Every account must belong to a named person or a documented service, with a recorded owner.

4.2 Access must be requested, approved by the system owner, and granted on least privilege.

4.3 Privileged access must use a separate account from day-to-day work and must be approved by the Chief Information Security Officer.

4.4 Users must authenticate with multi-factor authentication for remote, cloud and privileged access.

4.5 Access must be removed within one business day of termination, and adjusted within five business days of a role change.

4.6 System owners must review user access at least quarterly and privileged access at least quarterly, following the Access Review Procedure (PRO-002).

## 5. Exceptions

Through the Policy Management Procedure (PRO-001).

## 6. Enforcement

Accounts found outside this policy are disabled until the owner confirms they are needed.

## 7. Review

The owner reviews this policy at least every 12 months.
