# Review: control readiness crosswalk extension

- Reviewed: compliance-automation/control-crosswalk/ (new), compliance-automation/README.md (one line)
- Reviewer: Claude (builder self-review; Codex review still required)
- Date: 2026-12-05
- Expires: 2026-12-12
- Status: Open, pending Codex review and Nana's approval
- Pack: v1.0

Risk level: low. Offline data and a workbook generator. No tenant access, no cloud resources, no secrets, no CI changes.

## Findings

| # | Severity | File and line | Finding | Rule |
| --- | --- | --- | --- | --- |
| 1 | Medium | data/mappings/hipaa-to-nist-800-53r5.csv:1 | All HIPAA to 800-53 links are analyst-inferred. Marked inferred in the file and the workbook. Validate against NIST SP 800-66r2 before external use. | Flag anything unverified |
| 2 | Medium | data/mappings/iso27001-annex-a-to-nist-800-53r5-primary.csv:1 | ISO Annex A primary links are inferred; 25 of 93 have no overlap with NIST OLIR links. Listed in README for first check. | Flag anything unverified |
| 3 | Medium | data/assessments/assessments.yaml:1 | SIG domains, HECVAT sections and program versions are from memory. Every entry is marked verify. SIG is licensed; no content committed. | Never invent; copyright |
| 4 | Low | data/frameworks/nist-sp800-171r3.csv:1 | CMMC Level 2 uses 800-171 Rev 2, which is not loaded. Tab note says so. | Flag gaps |
| 5 | Low | scripts/build_crosswalk.py:55 | Two apparent typos in NIST's ISO references (6.11, 6.13) are read as 6.1.1 and 6.1.3, and family-level 800-53 references are expanded. Each case is logged on the Mapping Sources tab. | Do not silently change sources |
| 6 | Low | workbook/Control_Readiness_Crosswalk_Template.xlsx | Register omits IA-2(12), IA-8(1), SA-4(10), which are in NIST 800-53B Moderate. Not changed; flagged to Nana. | Plan vs repo conflicts get flagged, not fixed |
| 7 | Info | data/frameworks/nist-800-53r5-controls.csv | NIST titles contain em dashes; the fetch script replaces them with colons for house style. | No em dashes |

## Checks run

- 12 pytest tests pass, including a cell-by-cell check that every template formula, named range and drop-down is unchanged, a rebuild that keeps manual columns, and a LibreOffice recalculation with synthetic statuses and zero formula errors.
