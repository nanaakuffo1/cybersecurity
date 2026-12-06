---
id: PRO-003
type: procedure
title: Incident Handling Procedure
owner: Security Operations Lead
approver: Chief Information Security Officer
version: 0.1.0
status: draft
effective_date: null
next_review_date: null
parent: POL-003
controls:
  - IR-4
  - IR-5
  - IR-6
change_log:
  - version: 0.1.0
    date: "2026-12-05"
    author: Security Operations Lead
    summary: Starter template draft. Synthetic content for adoption.
---

# Incident Handling Procedure

Implements POL-003 statements 4.2 to 4.6. This is the step-by-step for handling a reported security event at {{ORG_NAME}}.

## 1. When to use it

Whenever a security event is reported to {{SECURITY_CONTACT}} or raised by monitoring.

## 2. Roles

| Role | Does |
| --- | --- |
| Incident handler | Runs the steps below and keeps the incident record. |
| Security Operations Lead | Assigns handlers and escalates high and critical incidents. |
| Chief Information Security Officer | Leads critical incidents and briefs leadership. |
| Legal counsel | Decides on notifications. |

## 3. Steps

1. **Record.** Open an incident record with the time reported, the reporter, and what was seen.
2. **Triage.** Confirm whether it is an incident and set a severity: low, medium, high or critical.
3. **Escalate.** High and critical go to the Chief Information Security Officer and legal counsel at once.
4. **Contain.** Isolate affected accounts or systems. Capture evidence (logs, disk and memory where needed) before any rebuild, and record the hash of each capture.
5. **Eradicate and recover.** Remove the cause, restore from known good state, and monitor for recurrence.
6. **Verify.** Re-test that the fix holds before the incident is marked resolved.
7. **Notify.** Legal counsel decides on and records any external notifications.
8. **Close.** For high and critical incidents, hold a lessons learned review within 10 business days and track each corrective action to closure.

## 4. Records kept

The incident record, the timeline, evidence hashes, notification decisions and corrective actions. Kept for at least three years.
