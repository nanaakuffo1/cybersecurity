---
id: PRO-001
type: procedure
title: Policy Management Procedure
owner: Governance, Risk and Compliance Lead
approver: Chief Information Security Officer
version: 0.1.0
status: draft
effective_date: null
next_review_date: null
parent: POL-001
controls:
  - PM-1
  - PL-1
change_log:
  - version: 0.1.0
    date: "2026-12-05"
    author: Governance, Risk and Compliance Lead
    summary: Starter template draft. Synthetic content for adoption.
---

# Policy Management Procedure

Implements POL-001 statements 4.1 to 4.3. This is how {{ORG_NAME}} creates, changes, approves, reviews and retires controlled documents.

## 1. When to use it

Any new document, any change to an existing one, every scheduled review, every exception request, and every retirement.

## 2. Roles

| Role | Does |
| --- | --- |
| Author | Drafts the change and opens the change request (pull request). |
| Document owner | Confirms the change is right and complete. |
| Approver | Approves the change. Approval is the merge. |
| Governance, Risk and Compliance Lead | Runs the weekly review check and chases overdue reviews. |

## 3. Steps

1. The author copies the right template from `templates/`, or edits the existing document, on a branch.
2. The author updates the front matter: bump `version` (major for a change of intent or scope, minor for new or changed requirements, patch for typos), set `status: in-review`, and add a new first entry to `change_log`.
3. The author opens a pull request. The automated check validates the metadata, the parent links and the control ids, and blocks the merge on any error.
4. The document owner reviews the content. The approver reviews and, when satisfied, sets `status: approved`, the `effective_date` and the `next_review_date` (at most 12 months out), then approves and merges.
5. After the merge, the published version is tagged `<id>/v<version>` in the repository, which is the audit record of what was in force and when.
6. For a scheduled review with no changes, the owner still bumps the patch version, moves `next_review_date`, and records "Reviewed, no change" in `change_log`.
7. To retire a document, set `status: retired` and record why. Child documents must be retired or moved to a new parent in the same change.
8. Exceptions are recorded as a change request against the affected document, with the expiry date and compensating controls, and approved by the document approver.

## 4. Records kept

The repository history, the pull request with its approval, the version tags, and `index.json` (generated on every change) are the records. They are kept for as long as the repository exists.
