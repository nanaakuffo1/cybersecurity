# Review: policy document control (PR #5), independent

- Reviewed: PR #5, branch claude/project-thread-ikafj0 at 60e5a8c. policies-and-standards/ (schema, scripts/doccontrol.py, tests, index.json, starter documents), .github/workflows/doc-control.yml
- Reviewer: Claude (independent reviewer; did not build PR #5)
- Date: 2026-12-05
- Expires: 2026-12-12
- Status: Open. No high severity findings; no code changed. Nana decides fixes and merge.
- Pack: v1.0 (GLOBAL.md, SECURITY-AGENT.md, CYBERSECURITY-AGENT.md)

Out of scope (decided by Nana, not reopened): keeping the tag job, starter documents as drafts, NIST SP 800-53 r5 mapping, JSON index as the GRC platform interface.

## Findings

| # | Severity | File and line | Finding | Rule |
| --- | --- | --- | --- | --- |
| 1 | Medium | policies-and-standards/scripts/doccontrol.py:177-191; .github/workflows/doc-control.yml:86-88 | An approved document can be edited on main without a version bump or new change_log entry. Nothing compares a document against its previous approved state, and versions can also go down. The tag job then skips the existing `<id>/v<version>` tag, so the published tag and the sha256 in index.json silently point at different text. Suggested fix: on pull requests, compare against index.json on the base branch and fail when an approved document's sha256 changed but its version did not increase. | Document control integrity; evidence integrity |
| 2 | Medium | .github/workflows/doc-control.yml:13-16, 61 | Design says approval equals merge, but main is not protected (`protected: false`; rulesets API returns "Upgrade to GitHub Pro" on this private repo, checked 2026-12-05). A direct push to main that sets `status: approved` is tagged as an approved, published version with no PR and no review. The `approver` field is free text and never checked against who merged. Options: GitHub Pro or a public repo for branch protection, or have the tag job skip commits not associated with a merged PR (`repos/{owner}/{repo}/commits/{sha}/pulls`). | Never push directly to main; his approval before merge |
| 3 | Low | policies-and-standards/schema/document.schema.json:31-35; .github/workflows/doc-control.yml:81, 84, 89 | `title` allows newlines and tabs. The tag step writes one tab-separated line per document, so a title containing a newline splits into an extra line whose first field becomes a tag name. Reproduced: title `"Info\nevil-tag\tx"` passes the schema and the loop reads a tag named `evil-tag`. A YAML block scalar (`title: \|`) adds a trailing newline by accident and would break the job. Needs write access to main, so not an outside injection path. Fix: add `"pattern": "^[^\\t\\r\\n]+$"` to title (and owner, approver), or emit JSON lines and parse with jq. | Workflow input hygiene |
| 4 | Low | policies-and-standards/requirements.txt:2-4 | Direct dependencies are pinned, but transitive ones (attrs, referencing, rpds-py, jsonschema-specifications, iniconfig, pluggy, packaging) are not, and there are no hashes. Fix: full lock with `--require-hashes`. | Pinned dependencies |
| 5 | Low | .github/workflows/doc-control.yml:9-16 | Path filters omit compliance-automation/control-crosswalk/data/frameworks/nist-800-53r5-controls.csv, which doccontrol.py validates control ids against. A catalog change that drops an id is not caught until the Monday run. Fix: add that path to both filters. | Absence is not proof |
| 6 | Low | policies-and-standards/scripts/doccontrol.py:131-136 | A file that is not valid UTF-8 crashes with a UnicodeDecodeError traceback (reproduced). A file saved with a UTF-8 BOM, common from Windows editors, is reported as "no YAML front matter", then cascades into "parent does not exist" errors for its children (reproduced). Both fail closed, but the messages mislead adopters. Fix: decode with `utf-8-sig` and report decode errors per file. | Clear, actionable errors for third-party adopters |
| 7 | Info | policies-and-standards/schema/document.schema.json:56, 61, 92 | `"format": "date"` is not enforced because the validator is built without a FormatChecker. doccontrol.py:174-176 and 192-194 compensate, so no gap today; GRC platform or another consumer reusing the schema alone would not get real date checks. | Schema is the contract |
| 8 | Info | policies-and-standards/scripts/doccontrol.py:233-236 | When an approved document goes to `in-review` on main for a revision, it drops out of the approved set in index.json, so GRC platform loses the effective version until the revision is approved. Works if revisions stay on PR branches until approval; worth one line in the README. | Document control process |

## Workflow security checks that passed

- Top level `permissions: contents: read`; `contents: write` only on `tag-published`, which runs only on push to main after `validate` passes.
- Trigger is `pull_request`, not `pull_request_target`, so fork code never sees a write token.
- `actions/checkout` pinned to 11d5960a326750d5838078e36cf38b85af677262, confirmed by `git ls-remote` to be tags v4 and v4.4.0.
- `persist-credentials: false` on the validate job. The tag job keeps credentials because it must push, and runs no third-party code after checkout.
- `github.event_name` is passed through `env`, not interpolated into the script. The heredoc is quoted (`<<'PY'`). Tag and message are quoted in `git tag`.
- Tag names come from schema-checked `id` and semver `version` only, and the job never moves or deletes an existing tag.

## Checks run

- `pytest -q tests` in policies-and-standards: 36 passed.
- `doccontrol.py --check-index` on the starter set: 6 documents, 0 errors, 0 warnings.
- PR #5 checks on 60e5a8c: "Validate documents and index" success, "Tag approved versions" skipped (expected on pull_request).
- Reproductions for findings 3 and 6 run on scratch copies in /tmp, not in the repo.

## Is Codex set up to review this repo

No evidence that it is.

- PRs #1 to #5: no reviews, no review comments, no issue comments, no reactions, and no requested reviewers. PR #5's timeline shows only commits and the assignment to Nana.
- Check runs on PR #5 come only from github-actions.
- No AGENTS.md, .codex/ or other Codex config in the repo.
- Not verified: whether the Codex GitHub app is installed. This session cannot list installed apps (user/installations and hooks APIs are blocked). Nana can check at github.com/settings/installations and in Codex settings, where code review is turned on per repository, with an option for automatic reviews. Once on, commenting `@codex review` on a PR requests one. Source: https://developers.openai.com/codex/integrations/github

Nothing was installed or enabled by this review.
