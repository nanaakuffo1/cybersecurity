# Crosswalk evidence connector (local run)

Pack v1.0. Feeds the results of your local scans into a copy of the [Control Readiness Crosswalk](../../compliance-automation/control-crosswalk/) so readiness for every framework (GovRAMP, TX-RAMP, FedRAMP, CMMC, ISO 27001, SOC 2 and the rest) can draw on automated evidence, not only manual status.

```
prowler-scan / aws-iam-audit run  ->  grc-findings (grc-findings.jsonl)  ->  crosswalk_evidence.py  ->  new workbook copy
```

## What it does

1. Reads one or more run folders that already hold `grc-findings.jsonl` (run [grc-findings](../grc-findings/) on them first). It checks each file's SHA-256 against the run's `manifest-sha256.txt` and stops if they differ.
2. Rolls up every `NIST-800-53-r5` evaluation per control, across all resources and runs you pass in.
3. Opens your local copy of the crosswalk workbook and writes a **new** copy with these columns added to the Control Register after the last template column:

| Column | Meaning |
|---|---|
| Automated Coverage | `Full` or `Partial`, from [prowler-scan/control-map.csv](../prowler-scan/control-map.csv). `Manual evidence needed` when no scanner check maps to the control. |
| Auto Result - System A / B | `Pass`, `Fail` (any resource failed), `Partial` (passes plus inconclusive), `Inconclusive`, `Skipped (muted)`, `No failures reported (fail-only source)`, `Not scanned in these runs`, `Manual evidence needed` |
| Auto Detail - System A / B | Pass, fail, inconclusive and skipped counts and how many resources |
| Auto Run (UTC) - System A / B | Latest collection time among the runs used |
| Auto Evidence - System A / B | Run folder, file name and SHA-256 of `grc-findings.jsonl` |
| Accept Auto? - System A / B | Yes / No drop-down for you. Kept across runs. |
| Auto vs Manual - System A / B | Formula: `Conflict: manual Met, scan Fail`, `Scan Fail`, `Scan Pass, manual not Met`, or blank |

It also adds an **Automated Evidence** tab (one row per run loaded) and a Change Log row.

## Manual status stays in charge

The Met? columns, and so every framework tab and the Dashboard, still read only your manual Impl. Status and Evidence Status. The connector does not touch them unless you ask:

- Mark `Accept Auto? = Yes` on the rows you have reviewed.
- Run again with `--apply-accepted`. For accepted rows whose result is `Pass` with `Full` coverage, it sets Impl. Status to `Implemented` and Evidence Status to `Accepted`, and fills the evidence URL if it is blank. Those rows then count as Met everywhere.
- A `Fail`, a `Partial`, or a pass with only `Partial` coverage is never applied. Each change is listed in `summary.json` and the Change Log.

aws-iam-audit only reports failures, so a control it covers with no failure shows `No failures reported (fail-only source)`, never `Pass`.

## Run

```bash
python crosswalk_evidence.py \
  --workbook "<evidence folder>/Control_Readiness_Crosswalk.xlsx" \
  --run "<evidence folder>/prowler-scan_aws_20261205T070000Z" \
  --run "<evidence folder>/aws-iam-audit_20261205T070000Z" \
  --system A \
  --output-path "<evidence folder>"
```

Output: `<evidence folder>/crosswalk-evidence_<UTC stamp>/` with the new workbook, `evidence-rollup.csv`, `summary.json` and `manifest-sha256.txt`. Use the new workbook as `--workbook` next time so your Accept column carries forward.

Needs Python 3.10+ and `openpyxl` (`python -m pip install --user openpyxl`). Offline: no network and no cloud calls.

## Guardrails

- The workbook, the run folders and the output folder must all be outside this toolkit and outside any git working tree. The script refuses otherwise. Your filled-in workbook holds real status and evidence references, so it never goes in the repo.
- The input workbook is never modified.
- The connector keeps the `crosswalk-evidence` folder next to `grc-findings` and `prowler-scan` in the same plain copy, because it reuses their control map and path guards.

## Tests

```bash
python -m unittest discover -s tests -v
```

Synthetic fixtures from the sibling scripts and the repo's crosswalk workbook (no statuses filled in), copied to a temp folder. The end-to-end tests skip if the workbook is not in your copy.
