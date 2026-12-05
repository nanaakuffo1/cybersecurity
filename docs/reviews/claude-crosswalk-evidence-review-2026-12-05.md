# Review: crosswalk evidence connector

- Reviewed: local-automation/crosswalk-evidence/ (new), local-automation/README.md (one row), compliance-automation/control-crosswalk/README.md (one section)
- Reviewer: Claude (builder self-review; Codex review still required)
- Date: 2026-12-05
- Expires: 2026-12-12
- Status: Open, pending Codex review and Nana's approval
- Pack: v1.0

Risk level: medium. Runs on a work machine against real scan output and writes a workbook that can change manual status when asked. Offline only: no network, no cloud calls, no secrets.

## Findings

| # | Severity | File and line | Finding | Rule |
| --- | --- | --- | --- | --- |
| 1 | Medium | local-automation/crosswalk-evidence/crosswalk_evidence.py:247 | `--apply-accepted` writes Impl. Status and Evidence Status. It is opt-in, limited to rows Nana marked Accept Auto? = Yes with a full-coverage Pass, writes only to a new copy, and logs each change. Confirm this is the acceptance flow Nana wants. | Write actions need Nana's approval |
| 2 | Medium | local-automation/prowler-scan/control-map.csv:1 | Coverage (full/partial) and the 800-53 links come from the runbook control map, which is analyst-built. A Pass means the mapped checks passed, not that the whole control is met. | Flag anything unverified |
| 3 | Low | local-automation/crosswalk-evidence/crosswalk_evidence.py:44 | Imports the sibling grc-findings module, so the plain copy must keep both folders. Stated in the README. | Plain-copy run model |
| 4 | Low | local-automation/crosswalk-evidence/crosswalk_evidence.py:162 | A control with mapped checks that produced no evaluation in the runs shows "Not scanned in these runs", not a pass. aws-iam-audit gaps show "No failures reported (fail-only source)". | Absence is not proof |
| 5 | Info | local-automation/crosswalk-evidence/tests/test_crosswalk_evidence.py:1 | Tests use synthetic fixtures and the repo workbook copied to a temp folder; the workbook, run folders and output are refused inside a git tree. LibreOffice recalculation of a synthetic accepted run showed zero formula errors and accepted rows as Met. | Synthetic data only |

## Checks run

- 11 unittest tests pass (crosswalk-evidence). Existing grc-findings and control-crosswalk tests rerun and pass.
