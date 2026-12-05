# Control Readiness Crosswalk

Pack v1.0. One workbook that tracks control readiness once, in NIST SP 800-53 Rev 5, and shows what that readiness means for every other framework and questionnaire a customer or auditor is likely to ask about.

## What is here

| Path | What it is |
| --- | --- |
| `workbook/Control_Readiness_Crosswalk_Template.xlsx` | Nana's original template, unchanged (SHA-256 `5ea31f3e...78d6ff`). Input to the generator. |
| `workbook/Control_Readiness_Crosswalk.xlsx` | Generated workbook: the template plus the new tabs below. Open this one. |
| `data/frameworks/` | Requirement lists: ISO 27001:2022 Annex A and clauses, NIST CSF 2.0, SP 800-171 r3, 800-53 catalog and 800-53B baselines, PCI DSS 4.0.1, CIS v8.1, HIPAA Security Rule. |
| `data/mappings/` | Direct mappings to 800-53: ISO Annex A (primary), HIPAA. |
| `data/sources/` | The NIST CSF 2.0 informative reference extract, the OSCAL manifest, and `sources.yaml` (every source, date, license limit). |
| `data/assessments/` | Questionnaires and programs (`assessments.yaml`) and the topic hub that cross-maps them (`topic-hub.csv`). |
| `scripts/fetch_nist_oscal.py` | Refreshes the NIST-derived CSVs from the official OSCAL content and writes a SHA-256 manifest. |
| `scripts/build_crosswalk.py` | Builds the generated workbook from the template plus the data. |
| `tests/` | 12 pytest tests, including a LibreOffice recalculation check. |

## How the workbook fits together

The Control Register stays the single source of truth. Nothing in the template moved: every existing formula, drop-down, named range and tab is untouched (a test checks this cell by cell).

New tabs:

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
| authoritative | Published by NIST or the framework owner | CSF 2.0 to 800-53; 800-171 r3 source controls; 800-53B baselines; CCM control links |
| derived | Joined through a shared NIST CSF 2.0 subcategory (A to CSF to B). Right direction, often broad | PCI DSS, CIS v8.1, ISO clauses, the ISO "related" column, CCM domain rollups |
| inferred | Analyst judgement, no published mapping loaded. Validate before relying on it | ISO Annex A primary list, HIPAA, Assessment Map topics, SIG and HECVAT names |

ISO Annex A uses an inferred primary list because the CSF join alone is too broad (for example, it links screening, A6.1, to 51 controls through the policy subcategories). 68 of 93 primary lists overlap the NIST-published links and are marked "inferred, corroborated by OLIR". The other 25 (for example A6.1 screening to PS-3) have no overlap because the CSF join never reaches the obvious control; they are marked "inferred" and are the first ones to check. The full derived set stays visible in its own column and is not counted.

The NIST source is the CSF 2.0 informative reference workbook, which carries references submitted by ISO, PCI SSC, CIS and CSA themselves. No control text from ISO, PCI, CIS, CSA or Shared Assessments is reproduced: IDs and short paraphrased titles only.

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

1. **CMMC**: CMMC Level 2 assesses SP 800-171 Rev 2 (110 requirements). Only Rev 3 is loaded. Rev 2 and its 800-53 mapping are the next add for CMMC readiness.
2. **HIPAA**: the 800-53 links are inferred. NIST SP 800-66r2 has a crosswalk, but the CPRT export used here carries no 800-53 links. Validate before use.
3. **SOC 2**: the template's TSC to NIST links stay as proposed. AICPA publishes an official TSC to 800-53 r5 mapping; loading it would make those authoritative.
4. **SIG and HECVAT**: domain and section names are from memory of public material and are marked Verify. SIG is licensed; do not commit SIG content here.
5. **CCM version**: NIST's references use CCM v4.0. CSA may have released v4.1; check before quoting CCM IDs to a customer.
6. **Register vs NIST Moderate**: IA-2(12), IA-8(1) and SA-4(10) are in the NIST 800-53B Moderate baseline but not in the Control Register. The register follows GovRAMP, so this may be intended. Not changed.
7. **Source anomalies**: NIST's ISO references include clause "6.11" and "6.13", read as 6.1.1 and 6.1.3, and family-level 800-53 references ("CP", "IR", "PT") that the generator expands to the family's base controls. All are listed on the Mapping Sources tab after each build.
8. **Prowler**: `local-automation/prowler-scan/control-map.csv` (PR #1, not merged) already keys Prowler checks to 800-53 IDs. Once merged, a Prowler evidence column can join on Control ID in the Crosswalk tab.

## Guardrails

Defensive and offline. No tenant, cloud account or customer data is touched. The fetch script reads public NIST files only. Synthetic statuses only in tests.
