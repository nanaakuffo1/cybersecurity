"""Tests for doccontrol.py. Pack v1.0. Synthetic documents only."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "scripts"))
import doccontrol as dc  # noqa: E402

TODAY = "2027-03-01"


def make_doc(doc_id: str, doc_type: str, *, parent: str | None = None, status: str = "approved",
             version: str = "1.0.0", effective: str | None = "2027-01-01", review: str | None = "2027-12-31",
             controls: tuple[str, ...] = ("AC-2",), owner: str = "Example Owner", log_version: str | None = None,
             body: str = "Body for Example Org.", filename: str | None = None) -> tuple[str, str]:
    def scalar(v: str | None) -> str:
        return "null" if v is None else f'"{v}"'

    lines = [
        "---",
        f"id: {doc_id}",
        f"type: {doc_type}",
        f"title: Synthetic {doc_id}",
        f"owner: {owner}",
        "approver: Example Approver",
        f"version: {version}",
        f"status: {status}",
        f"effective_date: {scalar(effective)}",
        f"next_review_date: {scalar(review)}",
        f"parent: {parent if parent else 'null'}",
        "controls: [" + ", ".join(controls) + "]",
        "change_log:",
        f"  - version: {log_version or version}",
        '    date: "2027-01-01"',
        "    author: Example Owner",
        "    summary: Synthetic test entry.",
        "---",
        "",
        body,
        "",
    ]
    folder = {"policy": "policies", "standard": "standards", "procedure": "procedures"}[doc_type]
    return f"{folder}/{filename or doc_id + '-synthetic.md'}", "\n".join(lines)


def setup(tmp_path: Path, docs: list[tuple[str, str]]) -> Path:
    base = tmp_path / "pas"
    for rel, text in docs:
        path = base / "documents" / rel
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text, encoding="utf-8")
    (base / "placeholders.yaml").write_text("placeholders:\n  ORG_NAME: org\n", encoding="utf-8")
    return base


def run(base: Path, *extra: str) -> int:
    return dc.run([
        "--docs", str(base / "documents"),
        "--index", str(base / "index.json"),
        "--placeholders", str(base / "placeholders.yaml"),
        "--today", TODAY,
        *extra,
    ])


def good_set() -> list[tuple[str, str]]:
    return [
        make_doc("POL-001", "policy", controls=("AC-1", "AC-2")),
        make_doc("STD-001", "standard", parent="POL-001", controls=("AC-6",)),
        make_doc("PRO-001", "procedure", parent="STD-001", controls=("AC-2", "AC-6(7)")),
        make_doc("PRO-002", "procedure", parent="POL-001", status="draft", version="0.2.0",
                 effective=None, review=None),
    ]


def test_repo_documents_pass_and_index_is_current(capsys):
    assert dc.run(["--check-index"]) == 0
    out = capsys.readouterr().out
    assert "0 errors" in out


def test_good_set_passes_and_builds_index(tmp_path, capsys):
    base = setup(tmp_path, good_set())
    assert run(base, "--write-index") == 0
    index = json.loads((base / "index.json").read_text())
    by_id = {d["id"]: d for d in index["documents"]}
    assert index["document_count"] == 4
    assert by_id["POL-001"]["children"] == ["PRO-002", "STD-001"]
    assert by_id["STD-001"]["children"] == ["PRO-001"]
    assert index["controls"]["AC-2"] == ["POL-001", "PRO-001", "PRO-002"]
    assert len(by_id["PRO-001"]["sha256"]) == 64
    assert by_id["PRO-001"]["path"] == "documents/procedures/PRO-001-synthetic.md"
    # deterministic: a second write produces identical bytes, so --check-index passes
    assert run(base, "--check-index") == 0


def errors_for(tmp_path, capsys, docs, *extra) -> str:
    base = setup(tmp_path, docs)
    assert run(base, *extra) == 1
    return capsys.readouterr().out


def test_missing_owner_fails_schema(tmp_path, capsys):
    rel, text = make_doc("POL-001", "policy")
    text = text.replace("owner: Example Owner\n", "")
    out = errors_for(tmp_path, capsys, [(rel, text)])
    assert "'owner' is a required property" in out


def test_no_front_matter(tmp_path, capsys):
    out = errors_for(tmp_path, capsys, [("policies/POL-001-x.md", "# No header\n")])
    assert "no YAML front matter" in out


def test_id_prefix_must_match_type(tmp_path, capsys):
    out = errors_for(tmp_path, capsys, [make_doc("PRO-009", "policy")])
    assert "does not match type policy" in out


def test_file_name_must_start_with_id(tmp_path, capsys):
    out = errors_for(tmp_path, capsys, [make_doc("POL-001", "policy", filename="access-policy.md")])
    assert "file name must start with the id" in out


def test_duplicate_ids(tmp_path, capsys):
    docs = [make_doc("POL-001", "policy"), make_doc("POL-001", "policy", filename="POL-001-copy.md")]
    out = errors_for(tmp_path, capsys, docs)
    assert "duplicate id POL-001" in out


def test_broken_parent(tmp_path, capsys):
    out = errors_for(tmp_path, capsys, [make_doc("PRO-001", "procedure", parent="POL-404")])
    assert "parent POL-404 does not exist" in out


def test_procedure_needs_parent_and_policy_has_none(tmp_path, capsys):
    docs = [make_doc("PRO-001", "procedure"), make_doc("POL-001", "policy", parent="POL-002"),
            make_doc("POL-002", "policy")]
    out = errors_for(tmp_path, capsys, docs)
    assert "a procedure must name its parent" in out
    assert "a policy cannot have a parent" in out


def test_procedure_cannot_be_a_parent(tmp_path, capsys):
    docs = [make_doc("POL-001", "policy"), make_doc("PRO-001", "procedure", parent="POL-001"),
            make_doc("PRO-002", "procedure", parent="PRO-001")]
    out = errors_for(tmp_path, capsys, docs)
    assert "schema: parent" in out


def test_standard_cannot_sit_under_standard(tmp_path, capsys):
    docs = [make_doc("POL-001", "policy"), make_doc("STD-001", "standard", parent="POL-001"),
            make_doc("STD-002", "standard", parent="STD-001")]
    out = errors_for(tmp_path, capsys, docs)
    assert "a standard cannot sit under a standard" in out


def test_retired_parent_with_live_child(tmp_path, capsys):
    docs = [make_doc("POL-001", "policy", status="retired"),
            make_doc("PRO-001", "procedure", parent="POL-001")]
    out = errors_for(tmp_path, capsys, docs)
    assert "parent POL-001 is retired" in out


def test_retired_child_under_retired_parent_is_fine(tmp_path):
    docs = [make_doc("POL-001", "policy", status="retired"),
            make_doc("PRO-001", "procedure", parent="POL-001", status="retired")]
    assert run(setup(tmp_path, docs)) == 0


def test_approved_child_under_draft_parent(tmp_path, capsys):
    docs = [make_doc("POL-001", "policy", status="draft", version="0.1.0", effective=None, review=None),
            make_doc("PRO-001", "procedure", parent="POL-001")]
    out = errors_for(tmp_path, capsys, docs)
    assert "approved document under parent POL-001 that is draft" in out


def test_approved_needs_dates_and_major_version(tmp_path, capsys):
    docs = [make_doc("POL-001", "policy", version="0.9.0", effective=None, review=None)]
    out = errors_for(tmp_path, capsys, docs)
    assert "needs an effective_date" in out
    assert "needs a next_review_date" in out
    assert "must be version 1.0.0 or later" in out


def test_review_must_follow_effective_and_be_real_date(tmp_path, capsys):
    docs = [make_doc("POL-001", "policy", effective="2027-06-01", review="2027-05-01"),
            make_doc("POL-002", "policy", review="2027-02-30")]
    out = errors_for(tmp_path, capsys, docs)
    assert "next_review_date must be after effective_date" in out
    assert "2027-02-30 is not a real date" in out


def test_change_log_must_match_version(tmp_path, capsys):
    out = errors_for(tmp_path, capsys, [make_doc("POL-001", "policy", version="1.1.0", log_version="1.0.0")])
    assert "newest change_log entry is 1.0.0" in out


def test_bad_semver(tmp_path, capsys):
    out = errors_for(tmp_path, capsys, [make_doc("POL-001", "policy", version="1.0")])
    assert "schema: version" in out


def test_unknown_control_in_catalog(tmp_path, capsys):
    out = errors_for(tmp_path, capsys, [make_doc("POL-001", "policy", controls=("AC-2", "ZZ-99"))])
    assert "ZZ-99 is not in the NIST SP 800-53 r5 catalog" in out


def test_overdue_warns_then_fails_with_flag(tmp_path, capsys):
    docs = [make_doc("POL-001", "policy", review="2027-02-01")]
    base = setup(tmp_path, docs)
    assert run(base) == 0
    assert "review overdue since 2027-02-01 (owner: Example Owner)" in capsys.readouterr().out
    assert run(base, "--fail-on-overdue") == 1


def test_due_soon_warns(tmp_path, capsys):
    base = setup(tmp_path, [make_doc("POL-001", "policy", review="2027-03-20")])
    assert run(base) == 0
    assert "review due 2027-03-20" in capsys.readouterr().out


def test_draft_is_never_overdue(tmp_path, capsys):
    docs = [make_doc("POL-001", "policy", status="draft", version="0.1.0", effective=None, review=None)]
    assert run(setup(tmp_path, docs), "--fail-on-overdue") == 0


def test_placeholders_known_unknown_and_strict(tmp_path, capsys):
    base = setup(tmp_path, [make_doc("POL-001", "policy", body="{{ORG_NAME}} policy.")])
    assert run(base) == 0
    assert run(base, "--strict") == 1
    assert "placeholders not replaced: ORG_NAME" in capsys.readouterr().out
    out = errors_for(tmp_path / "b", capsys, [make_doc("POL-001", "policy", body="{{CLIENT}} policy.")])
    assert "unknown placeholders CLIENT" in out


def test_stale_index_fails_check(tmp_path, capsys):
    base = setup(tmp_path, good_set())
    assert run(base, "--write-index") == 0
    doc = base / "documents" / "policies" / "POL-001-synthetic.md"
    doc.write_text(doc.read_text().replace("Body for", "Changed body for"))
    assert run(base, "--check-index") == 1
    assert "index.json is stale" in capsys.readouterr().out


def test_write_index_refused_on_errors(tmp_path):
    base = setup(tmp_path, [make_doc("PRO-001", "procedure", parent="POL-404")])
    assert run(base, "--write-index") == 1
    assert not (base / "index.json").exists()


def test_missing_catalog_only_warns(tmp_path, capsys):
    base = setup(tmp_path, [make_doc("POL-001", "policy")])
    assert run(base, "--catalog", str(tmp_path / "none.csv")) == 0
    assert "catalog not found" in capsys.readouterr().out


def test_relative_docs_path(tmp_path, monkeypatch):
    base = setup(tmp_path, good_set())
    monkeypatch.chdir(tmp_path)
    assert dc.run(["--docs", "pas/documents", "--index", "pas/index.json",
                   "--placeholders", "pas/placeholders.yaml", "--today", TODAY, "--write-index"]) == 0
    index = json.loads((base / "index.json").read_text())
    assert index["documents"][0]["path"] == "documents/policies/POL-001-synthetic.md"


@pytest.mark.parametrize("path", sorted((ROOT / "documents").rglob("*.md")) + sorted((ROOT / "templates").glob("*.md")))
def test_no_em_dashes(path):
    assert chr(0x2014) not in path.read_text(encoding="utf-8")
