# Review: policy document control (docs as code)

- Reviewed: policies-and-standards/ (all new except README rewrite), .github/workflows/doc-control.yml (new), README.md (one row)
- Reviewer: Claude (builder self-review; Codex review still required)
- Date: 2026-12-05
- Expires: 2026-12-12
- Status: Open, pending Codex review and Nana's approval
- Pack: v1.0

Risk level: medium. The workflow adds a job with `contents: write` that pushes git tags on main. Everything else is offline file checks. No network calls from the script, no cloud resources, no secrets, synthetic content only.

## Findings

| # | Severity | File and line | Finding | Rule |
| --- | --- | --- | --- | --- |
| 1 | Medium | .github/workflows/doc-control.yml:65 | `tag-published` has `contents: write` and pushes `<id>/v<version>` tags for approved documents after a push to main. Scoped to that one job, runs only after validation passes, never moves or deletes an existing tag. Confirm Nana wants the workflow writing tags. | Write actions need Nana's approval |
| 2 | Medium | policies-and-standards/documents/ | Starter documents are synthetic and left as `draft` 0.1.0. Content (roles, timelines such as one business day removal, 90 day inactivity, 3 year retention) is a reasonable default, not a verified requirement for any organization. | Flag anything unverified |
| 3 | Low | policies-and-standards/scripts/doccontrol.py:244 | Overdue reviews are warnings on pull requests and errors only on the weekly run (`--fail-on-overdue`), so an unrelated edit is not blocked by another document's overdue review. | Design choice to confirm |
| 4 | Low | policies-and-standards/scripts/doccontrol.py:43 | Control ids are checked against the crosswalk catalog CSV. If that file moves, the check falls back to format only and prints a warning rather than failing. | Absence is not proof |
| 5 | Info | policies-and-standards/index.json:1 | Resolved Dec 5: Nana chose the JSON index as the GRC platform interface and confirmed 800-53 r5 mapping. Treat the index format as a contract; bump `format` on breaking changes. | Flag anything unverified |
| 6 | Info | policies-and-standards/.gitattributes:1 | Forces LF so the SHA-256 per document in index.json matches across Windows and Linux checkouts. | Evidence integrity |

## Checks run

- 37 pytest tests pass (policies-and-standards/tests, including the relative --docs path Codex found). Existing control-crosswalk tests rerun: 16 pass.
- `doccontrol.py --check-index` on the starter set: 6 documents, 0 errors, 0 warnings. `--strict` fails as expected on the starter placeholders.
- Checkov (github_actions framework) on the repo: 76 passed, 0 failed.
- Tag step logic exercised in a scratch git repo: tags only approved documents, skips existing tags.
- No em dashes in documents, templates or workflow.
