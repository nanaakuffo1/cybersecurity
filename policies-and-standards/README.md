# Policies and Standards: document control

Pack v1.0. A docs-as-code source of truth for policies, standards and procedures. Each document is a Markdown file with a YAML header. Git holds every version, a pull request is the change request, the approver's merge is the approval, and a tag records each published version. One script checks the set and writes `index.json`, the feed a GRC platform will read.

No database, no app, nothing to host. Document control only: no attestation, PDF export or API yet.

## What is here

| Path | What it is |
| --- | --- |
| `documents/policies/` | Policies (`POL-NNN`). Top of the hierarchy, no parent. |
| `documents/standards/` | Standards (`STD-NNN`). Parent is a policy. Empty in the starter set. |
| `documents/procedures/` | Procedures (`PRO-NNN`). Parent is a policy or a standard. |
| `templates/` | Blank policy, standard and procedure to copy. |
| `schema/document.schema.json` | JSON Schema for the YAML header. |
| `scripts/doccontrol.py` | Validates every document and writes `index.json`. |
| `index.json` | Generated. All documents, their parent and children, controls, file hash and change log. Do not edit by hand. |
| `placeholders.yaml` | Placeholders an adopter replaces, such as `{{ORG_NAME}}`. |
| `tests/` | pytest tests on synthetic documents. |
| `../.github/workflows/doc-control.yml` | Runs the checks on pull requests and weekly; tags approved versions on main. |

## Starter set

All synthetic, all `draft` at 0.1.0 until an adopter approves them.

| Policy | Procedure | NIST SP 800-53 r5 |
| --- | --- | --- |
| POL-001 Information Security Policy | PRO-001 Policy Management Procedure (how this folder is run) | PM-1, PL-1, PL-4 |
| POL-002 Access Control Policy | PRO-002 Access Review Procedure | AC-1, AC-2, AC-2(3), AC-3, AC-6, AC-6(7), IA-2 |
| POL-003 Incident Response Policy | PRO-003 Incident Handling Procedure | IR-1, IR-4, IR-5, IR-6, IR-8 |

Control ids use the same key as the control crosswalk (`compliance-automation/control-crosswalk/data/frameworks/nist-800-53r5-controls.csv`), and the script checks each id against that catalog.

## Header fields

```yaml
id: POL-002                 # POL, STD or PRO plus 3 digits; file name starts with it
type: policy                # policy | standard | procedure
title: Access Control Policy
owner: Chief Information Security Officer   # a role, not a person
approver: Chief Executive Officer
version: 1.0.0              # semver: major = intent or scope, minor = requirements, patch = typo
status: approved            # draft | in-review | approved | retired
effective_date: "2027-01-15"   # required when approved or retired
next_review_date: "2028-01-15" # required when approved
parent: null                # policy: null; standard: POL id; procedure: POL or STD id
controls: [AC-1, AC-2]      # NIST SP 800-53 r5 ids
change_log:                 # newest first; first entry matches version
  - version: 1.0.0
    date: "2027-01-15"
    author: Chief Information Security Officer
    summary: First approved version.
```

## What the check enforces

Errors block the merge:

- Header present and valid against the schema; id prefix matches type; file name starts with the id; ids unique.
- Hierarchy: policy has no parent, standard sits under a policy, procedure under a policy or standard, and the parent exists.
- No live document under a retired parent; no approved document under a parent that is not approved.
- Approved and retired documents are 1.0.0 or later and carry their dates; review date falls after effective date.
- Newest change log entry matches the version; no duplicate change log versions.
- Control ids exist in the 800-53 r5 catalog.
- Placeholders are ones listed in `placeholders.yaml`.
- `index.json` matches the documents.

Warnings: review due within 30 days; review overdue (an error on the weekly run, so the run turns red); approved document with no controls.

## Run it

Requires Python 3.10 or newer. Check yours with 'python3 --version'

```bash
pip install -r policies-and-standards/requirements.txt
python3 policies-and-standards/scripts/doccontrol.py --write-index   # after editing a document
python3 policies-and-standards/scripts/doccontrol.py --check-index   # what the pull request runs
python3 -m pytest -q policies-and-standards/tests
```

Flags: `--fail-on-overdue` (weekly run), `--strict` (fail on any placeholder left, for adopters once set up), `--today YYYY-MM-DD`.

## Change, approve, publish

The full steps are in PRO-001. In short: branch, edit, bump the version, add a change log entry, run `--write-index`, open a pull request. The approver sets `status: approved` and the dates, and merges. On main, the workflow tags the version as `<id>/v<version>`, for example `POL-002/v1.0.0`.

## Adopting this template

1. Copy this folder and `.github/workflows/doc-control.yml` into your repository.
2. Replace every placeholder in `placeholders.yaml` throughout `documents/`, then run with `--strict` to confirm none are left.
3. Replace the roles with your own, review the content, and approve each document through PRO-001.
4. If you do not keep the crosswalk catalog, point `--catalog` at any CSV with an `id` column of 800-53 r5 ids; without one, ids are checked for format only.

## index.json for GRC platform

`format: doccontrol-index/v1`. One entry per document with its metadata, `children`, `path` (relative to this folder), the file's SHA-256, and the change log, plus a `controls` map from each 800-53 id to the documents that cite it. It holds no dates computed from today, so it only changes when a document changes.

Decided Dec 5: GRC platform reads this JSON file as its interface (it may later load it into its own database or put an API in front of it; git stays the source of truth). NIST SP 800-53 r5 is the confirmed mapping framework.
