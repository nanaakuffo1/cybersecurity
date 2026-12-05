# Control Readiness Crosswalk

Pack v1.0. One workbook that tracks control readiness once, in NIST SP 800-53 Rev 5, and shows what that readiness means for every other framework and questionnaire a customer or auditor is likely to ask about.

## What is here

| Path | What it is |
| --- | --- |
| `workbook/Control_Readiness_Crosswalk_Template.xlsx` | Nana's original template, unchanged (SHA-256 `5ea31f3e...78d6ff`). Input to the generator. |
| `workbook/Control_Readiness_Crosswalk.xlsx` | Generated workbook: the template plus the new tabs below. Open this one. |
| `data/frameworks/` | Requirement lists: FedRAMP Rev 5 baselines, TX-RAMP 2.0 Levels 1 and 2, CMMC 2.0 Levels 1 to 3, ISO 27001:2022 Annex A and clauses, NIST CSF 2.0, SP 800-171 r3, 800-53 catalog and 800-53B baselines, PCI DSS 4.0.1, CIS v8.1, HIPAA Security Rule, GDPR. |
| `data/mappings/` | Direct mappings to 800-53: ISO Annex A (primary), HIPAA, GDPR. |
| `data/sources/` | The NIST CSF 2.0 informative reference extract, the OSCAL manifest, and `sources.yaml` (every source, date, license limit). |
| `data/assessments/` | Questionnaires and programs (`assessments.yaml`) and the topic hub that cross-maps them (`topic-hub.csv`). |
| `scripts/fetch_nist_oscal.py` | Refreshes the NIST-derived CSVs from the official OSCAL content and writes a SHA-256 manifest. |
| `scripts/build_crosswalk.py` | Builds the generated workbook from the template plus the data. |
| `tests/` | 16 pytest tests, including a LibreOffice recalculation check. |

## How the workbook fits together

The Control Register stays the single source of truth. Nothing in the template moved: every existing formula, drop-down, named range and tab is untouched (a test checks this cell by cell). The one deliberate change is naming: the GovRAMP tier tabs and their column headers now read GovRAMP Snapshot (40), GovRAMP Core (60), GovRAMP Ready (80) and GovRAMP Authorized (319). No formula refers to those tab names.

New tabs:

- **TX-RAMP L1**: the 117 Level 1 controls, next to the template's TX-RAMP L2 tab. Every L1 control is also L2 and in the register.
- **FedRAMP Rev5**: 410 controls with LI-SaaS (tailoring action), Low (156), Moderate (323) and High (410) columns. The Dashboard counts each level. High-only controls are not in the GovRAMP register, so they show "No mapped control in register" until you add them.
- **CMMC 2.0**: Level 1 (17 practices, FAR 52.204-21), Level 2 (all 110 SP 800-171 r2 requirements, practice IDs like AC.L2-3.1.1) and Level 3 (24 SP 800-172 requirements). The Dashboard shows each level.
- **GDPR**: 37 security and accountability articles. GDPR is free on EUR-Lex; only article numbers and short titles are used.
- **ISO 27001 Annex A**: 93 controls with Statement of Applicability columns (Applicable, Justification).
- **ISO 27001 Clauses**: clauses 4 to 10. Certification needs these as well as Annex A.
- **NIST CSF 2.0**, **NIST 800-171 r3**, **PCI DSS 4.0.1**, **CIS v8.1**, **HIPAA Security**.
- **CCM Domains**: CSA CCM v4.0 / CAIQ v4 domains rolled up from CSA's own references.
- **Assessments**: CAIQ, SIG, HECVAT, FedRAMP, GovRAMP, TX-RAMP, SOC 2. What each is, who asks for it, access limits.
- **Assessment Map**: one row per security topic, read across to see where the same evidence answers SIG, CAIQ, HECVAT, SOC 2, ISO, PCI, CIS and HIPAA.
- **Mapping Sources**: every source, retrieval date, license limit, and the normalization notes from the last build.

Each framework row lists its mapped 800-53 controls. Formulas count how many of those are in the Control Register and how many are Met for System A and System B, then show a derived status: Met, Partial, Gap, Not Assessed, or No mapped control. The Dashboard gets a new block from row 38 with these counts per framework. The Crosswalk tab gets columns O onward: 800-53B Low, Moderate and High flags, and the CSF, ISO, 800-171, PCI, CIS and HIPAA IDs that map to each NIST control.

Derived status is an indicator for planning. A framework is met when its own requirements are assessed, so each tab also has a manual Assessed Status column.

Manual columns on generated tabs (Assessed Status, Owner, Notes, SoA fields) survive a rebuild: the generator reads them by ID from the input and writes them back.

## Mapping basis

Every row says how its mapping was made:

| Basis | Meaning | Where |
| --- | --- | --- |
| authoritative | Published by NIST or the framework owner | CSF 2.0 to 800-53; 800-171 r3 source controls; 800-53B, FedRAMP and TX-RAMP baselines; CMMC Level 3 (800-172) links; CCM control links |
| derived | Joined through a shared NIST CSF 2.0 subcategory (A to CSF to B), or through 800-171 r3 for CMMC Level 2. Right direction, often broad | PCI DSS, CIS v8.1, ISO clauses, the ISO "related" column, CCM domain rollups, CMMC Level 2 |
| inferred | Analyst judgement, no published mapping loaded. Validate before relying on it | ISO Annex A primary list, HIPAA, GDPR, six CMMC Level 2 rows, Assessment Map topics, SIG and HECVAT names |

ISO Annex A uses an inferred primary list because the CSF join alone is too broad (for example, it links screening, A6.1, to 51 controls through the policy subcategories). 68 of 93 primary lists overlap the NIST-published links and are marked "inferred, corroborated by OLIR". The other 25 (for example A6.1 screening to PS-3) have no overlap because the CSF join never reaches the obvious control; they are marked "inferred" and are the first ones to check. The full derived set stays visible in its own column and is not counted.

The NIST source is the CSF 2.0 informative reference workbook, which carries references submitted by ISO, PCI SSC, CIS and CSA themselves. No control text from ISO, PCI, CIS, CSA or Shared Assessments is reproduced: IDs and short paraphrased titles only.

## Automated evidence

[local-automation/crosswalk-evidence](../../local-automation/crosswalk-evidence/) reads GRC Findings from Prowler and aws-iam-audit runs and adds automated result, coverage and evidence columns to a copy of this workbook on the work machine. Manual status still drives readiness unless you accept a result. Filled-in copies stay in the approved evidence location, never in this repo.

## Rebuild

```bash
cd compliance-automation/control-crosswalk
pip install openpyxl pyyaml pytest
python3 scripts/fetch_nist_oscal.py            # optional: refresh NIST data (public GitHub, read-only)
python3 scripts/build_crosswalk.py \
  --in workbook/Control_Readiness_Crosswalk_Template.xlsx \
  --out workbook/Control_Readiness_Crosswalk.xlsx
python3 -m pytest -q tests
```

To refresh a workbook you have already filled in, pass it as `--in` and write to a new `--out`. The generator refuses to overwrite its input.

## Open items and things to verify

1. **CMMC**: Level 2 links come from SP 800-171 r3. Where r3 kept the same requirement number, the r3 source controls are used. Where r3 withdrew it, the successor's controls are used, which can be broader than r2 (for example 3.13.3 picks up AC-2 to AC-6). Six withdrawn items with no successor (3.5.6, 3.5.8, 3.5.9, 3.7.1, 3.13.2, 3.13.14) use inferred links. Titles for withdrawn items are short paraphrases. The Level 1 and Level 3 lists come from knowledge of 32 CFR 170 and need a check against the eCFR. Loading NIST's r2 Appendix D mapping would make Level 2 authoritative.
2. **HIPAA**: the 800-53 links are inferred. NIST SP 800-66r2 has a crosswalk, but the CPRT export used here carries no 800-53 links. Validate before use.
3. **SOC 2**: the template's TSC to NIST links stay as proposed. AICPA publishes an official TSC to 800-53 r5 mapping; loading it would make those authoritative.
4. **SIG and HECVAT**: domain and section names are from memory of public material and are marked Verify. SIG is licensed; do not commit SIG content here.
5. **CCM version**: NIST's references use CCM v4.0. CSA may have released v4.1; check before quoting CCM IDs to a customer.
6. **Register vs NIST Moderate**: IA-2(12), IA-8(1) and SA-4(10) are in the NIST 800-53B Moderate baseline but not in the Control Register. The register follows GovRAMP, so this may be intended. Not changed.
7. **Source anomalies**: NIST's ISO references include clause "6.11" and "6.13", read as 6.1.1 and 6.1.3, and family-level 800-53 references ("CP", "IR", "PT") that the generator expands to the family's base controls. All are listed on the Mapping Sources tab after each build.
8. **Prowler**: done. `local-automation/crosswalk-evidence` joins Prowler and aws-iam-audit findings to the Control Register by 800-53 ID (see Automated evidence above).
9. **FedRAMP source is legacy**: FedRAMP marks its Rev 5 baseline workbook LEGACY (June 23, 2026) and points to the 2026 Consolidated Rules. Counts here (Low 156, Moderate 323, High 410) are from that workbook. CA-8(2) is FedRAMP Moderate but not in the GovRAMP register.
10. **TX-RAMP version**: baselines are TX-RAMP 2.0 (Nov 2022). TX-RAMP Program Manual 4.0 (Feb 2026) exists; check whether the control lists changed.
11. **GDPR**: links are inferred and most land in the PT (privacy) family, which GovRAMP Moderate does not include, so many GDPR rows show "No mapped control in register". Article titles were written from knowledge; check them on EUR-Lex. GDPR obligations are legal as well as technical, so derived status says little about compliance.

## Guardrails

Defensive and offline. No tenant, cloud account or customer data is touched. The fetch script reads public NIST files only. Synthetic statuses only in tests.
