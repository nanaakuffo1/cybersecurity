# Review: AGENTS.md for Codex reviews

- Reviewed: AGENTS.md (new)
- Reviewer: Claude (builder self-review; Codex review still required)
- Date: 2026-12-06
- Expires: 2026-12-13
- Status: Open, pending Codex review and Nana's approval
- Pack: v1.0

Risk level: low. Documentation only. No code, workflow, or gate changes.

## Findings

| # | Severity | File and line | Finding | Rule |
| --- | --- | --- | --- | --- |
| 1 | Low | AGENTS.md:16 | The plan summary is copied from the project plan, which lives outside the repo. If Muse changes the plan, AGENTS.md goes stale until someone updates it. | Muse owns the plan |
| 2 | Low | AGENTS.md:24 | "Phase 1 starter pack never run" is the plan's wording. The repo already has local-automation/entra-id-evidence and a weekly workflow; that plan and repo conflict was flagged earlier and is unresolved. AGENTS.md tells agents to flag, not fix. | Plan and repo disagree: flag to Nana through Muse |
| 3 | Info | AGENTS.md:50 | Codex posts review comments on the PR and cannot commit; the file says its findings are recorded in docs/reviews/ in the same format. | Review format |

## Checks run

- No existing AGENTS.md or CLAUDE.md on main or in open PRs #5 and #6. No conflict.
- No em or en dashes in the new files (grep).
- No secrets, IDs, or real data in the new files.
