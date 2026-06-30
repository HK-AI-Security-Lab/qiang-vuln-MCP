from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

from pipeline.run_offline_pipeline import run_offline_pipeline


def _write_fragments(fragments_dir: Path) -> Path:
    fragments_dir.mkdir(parents=True, exist_ok=True)
    rows = [
        {
            "fragment_id": "frag-0001",
            "source_type": "commit_diff",
            "source_ref": "repo#abc123",
            "text": "user input reaches SQL query builder without validation",
            "created_at": "2026-06-29T00:00:00Z",
        },
        {
            "fragment_id": "frag-0002",
            "source_type": "issue",
            "source_ref": "repo#def456",
            "text": "external input concatenated into query caused injection",
            "created_at": "2026-06-29T00:00:00Z",
        },
    ]
    (fragments_dir / "fragments.jsonl").write_text(
        "\n".join(json.dumps(r) for r in rows), encoding="utf-8"
    )
    return fragments_dir


def _write_docs(docs_dir: Path) -> Path:
    docs_dir.mkdir(parents=True, exist_ok=True)
    (docs_dir / "secure.md").write_text(
        "# Input Validation\n"
        "All external input must be validated before reaching any sensitive sink.\n\n"
        "## Constraint\n"
        "Applications must not concatenate untrusted input into SQL query strings.\n\n"
        "## Principle\n"
        "Defense in depth requires layered validation at every trust boundary.\n\n"
        "## Case\n"
        "A login form used string concatenation for SQL queries and caused injection.\n\n"
        "## Process\n"
        "Review every pull request for input validation before merging changes.\n",
        encoding="utf-8",
    )
    return docs_dir


def _read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    rows: list[dict] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            rows.append(json.loads(line))
    return rows


def _prepare_both(tmp_path: Path) -> tuple[Path, Path, Path]:
    input_root = tmp_path / "input"
    output_root = tmp_path / "output"
    fragments_dir = _write_fragments(input_root / "fragments")
    docs_dir = _write_docs(input_root / "expert_docs")
    return fragments_dir, docs_dir, output_root


# --------------------------------------------------------------------------- #
# mode = a1 : only the historical-fragment line
# --------------------------------------------------------------------------- #

def test_a1_mode_runs_only_fragment_line(tmp_path: Path) -> None:
    fragments_dir, _docs_dir, output_root = _prepare_both(tmp_path)

    result = run_offline_pipeline(
        mode="a1",
        fragments_path=fragments_dir,
        output_root=output_root,
    )

    assert result["mode"] == "a1"
    assert result["stages_run"] == ["a1"]

    assert result["fragments"] == 2
    assert result["clue_cards"] >= 1
    assert result["patterns"] >= 1
    # A2 side did not run
    assert result["docs"] == 0
    assert result["vectors"] == 0
    assert result["rules"] == 0

    outputs = result["outputs"]
    clue_rows = _read_jsonl(Path(outputs["clue_cards"]))
    assert len(clue_rows) == result["clue_cards"]
    assert _read_jsonl(Path(outputs["semantic_chunks"])) == []
    assert _read_jsonl(Path(outputs["classified_chunks"])) == []

    # danger-pattern derived assets still land in the knowledge base
    rag_rows = _read_jsonl(Path(outputs["rag_vectors"]))
    assert any(r.get("metadata", {}).get("knowledge_type") == "danger_pattern" for r in rag_rows)
    rules_text = Path(outputs["rules"]).read_text(encoding="utf-8")
    assert "rule-dp-" in rules_text
    case_rows = _read_jsonl(Path(outputs["case_cards"]))
    assert any(r["case_id"].startswith("pattern-case-") for r in case_rows)


def test_a1_mode_does_not_require_docs_path(tmp_path: Path) -> None:
    fragments_dir, _docs_dir, output_root = _prepare_both(tmp_path)

    # docs_path intentionally omitted; must not raise
    result = run_offline_pipeline(mode="a1", fragments_path=fragments_dir, output_root=output_root)
    assert result["stages_run"] == ["a1"]


def test_a1_mode_missing_fragments_raises(tmp_path: Path) -> None:
    output_root = tmp_path / "output"
    with pytest.raises(Exception) as exc:
        run_offline_pipeline(mode="a1", fragments_path=None, output_root=output_root)
    assert "a1" in str(exc.value).lower()


def test_a1_mode_nonexistent_fragments_path_reports_stage(tmp_path: Path) -> None:
    output_root = tmp_path / "output"
    with pytest.raises(Exception) as exc:
        run_offline_pipeline(
            mode="a1",
            fragments_path=tmp_path / "does_not_exist",
            output_root=output_root,
        )
    text = str(exc.value).lower()
    assert any(tag in text for tag in ["a1", "source", "fragments", "input"])


# --------------------------------------------------------------------------- #
# mode = a2 : only the expert-doc line
# --------------------------------------------------------------------------- #

def test_a2_mode_runs_only_doc_line(tmp_path: Path) -> None:
    _fragments_dir, docs_dir, output_root = _prepare_both(tmp_path)

    result = run_offline_pipeline(
        mode="a2",
        docs_path=docs_dir,
        output_root=output_root,
    )

    assert result["mode"] == "a2"
    assert result["stages_run"] == ["a2"]

    assert result["docs"] == 1
    assert result["rules"] >= 1
    assert result["cases"] >= 1
    assert result["vectors"] >= 1
    # A1 side did not run
    assert result["fragments"] == 0
    assert result["clue_cards"] == 0
    assert result["patterns"] == 0

    outputs = result["outputs"]
    assert _read_jsonl(Path(outputs["clue_cards"])) == []
    assert _read_jsonl(Path(outputs["semantic_chunks"]))
    assert _read_jsonl(Path(outputs["classified_chunks"]))

    rag_rows = _read_jsonl(Path(outputs["rag_vectors"]))
    assert any(r.get("embedding") for r in rag_rows)
    rules_text = Path(outputs["rules"]).read_text(encoding="utf-8")
    assert "rule_id: rule-" in rules_text


def test_a2_mode_does_not_require_fragments_path(tmp_path: Path) -> None:
    _fragments_dir, docs_dir, output_root = _prepare_both(tmp_path)

    result = run_offline_pipeline(mode="a2", docs_path=docs_dir, output_root=output_root)
    assert result["stages_run"] == ["a2"]


def test_a2_mode_missing_docs_raises(tmp_path: Path) -> None:
    output_root = tmp_path / "output"
    with pytest.raises(Exception) as exc:
        run_offline_pipeline(mode="a2", docs_path=None, output_root=output_root)
    assert "a2" in str(exc.value).lower()


def test_a2_mode_nonexistent_docs_path_reports_stage(tmp_path: Path) -> None:
    output_root = tmp_path / "output"
    with pytest.raises(Exception) as exc:
        run_offline_pipeline(
            mode="a2",
            docs_path=tmp_path / "does_not_exist",
            output_root=output_root,
        )
    text = str(exc.value).lower()
    assert any(tag in text for tag in ["a2", "source", "docs", "input"])


# --------------------------------------------------------------------------- #
# mode = both (default) : full pipeline
# --------------------------------------------------------------------------- #

def test_both_mode_runs_full_pipeline(tmp_path: Path) -> None:
    fragments_dir, docs_dir, output_root = _prepare_both(tmp_path)

    result = run_offline_pipeline(
        mode="both",
        fragments_path=fragments_dir,
        docs_path=docs_dir,
        output_root=output_root,
    )

    assert result["mode"] == "both"
    assert result["stages_run"] == ["a1", "a2"]
    assert result["fragments"] == 2
    assert result["docs"] == 1
    assert result["clue_cards"] >= 1
    assert result["patterns"] >= 1
    assert result["rules"] >= 1
    assert result["cases"] >= 1
    assert result["vectors"] >= 1

    for path in result["outputs"].values():
        assert Path(path).exists()


def test_default_mode_is_both(tmp_path: Path) -> None:
    fragments_dir, docs_dir, output_root = _prepare_both(tmp_path)

    result = run_offline_pipeline(
        fragments_path=fragments_dir,
        docs_path=docs_dir,
        output_root=output_root,
    )
    assert result["mode"] == "both"
    assert result["stages_run"] == ["a1", "a2"]


def test_both_mode_requires_both_paths(tmp_path: Path) -> None:
    fragments_dir, _docs_dir, output_root = _prepare_both(tmp_path)
    with pytest.raises(Exception) as exc:
        run_offline_pipeline(mode="both", fragments_path=fragments_dir, docs_path=None, output_root=output_root)
    assert "a2" in str(exc.value).lower()


# --------------------------------------------------------------------------- #
# mode validation
# --------------------------------------------------------------------------- #

def test_invalid_mode_raises(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        run_offline_pipeline(mode="x", output_root=tmp_path / "out")


def test_mode_is_case_insensitive(tmp_path: Path) -> None:
    fragments_dir, docs_dir, output_root = _prepare_both(tmp_path)
    result = run_offline_pipeline(
        mode="A2",
        docs_path=docs_dir,
        output_root=output_root,
    )
    assert result["mode"] == "a2"


# --------------------------------------------------------------------------- #
# run_entry (scripts) delegation
# --------------------------------------------------------------------------- #

def _scripts_on_path() -> None:
    scripts_root = Path(__file__).resolve().parents[2] / "scripts"
    if str(scripts_root) not in sys.path:
        sys.path.insert(0, str(scripts_root))


def test_run_entry_a1_mode(tmp_path: Path) -> None:
    _scripts_on_path()
    from run_pipeline_entry import run_entry

    fragments_dir, _docs_dir, output_root = _prepare_both(tmp_path)
    result = run_entry(mode="a1", fragments_path=str(fragments_dir), docs_path=None, output_root=str(output_root))
    assert result["mode"] == "a1"
    assert result["stages_run"] == ["a1"]
    assert result["fragments"] == 2


def test_run_entry_a2_mode(tmp_path: Path) -> None:
    _scripts_on_path()
    from run_pipeline_entry import run_entry

    _fragments_dir, docs_dir, output_root = _prepare_both(tmp_path)
    result = run_entry(mode="a2", fragments_path=None, docs_path=str(docs_dir), output_root=str(output_root))
    assert result["mode"] == "a2"
    assert result["stages_run"] == ["a2"]
    assert result["docs"] == 1


def test_run_entry_both_mode(tmp_path: Path) -> None:
    _scripts_on_path()
    from run_pipeline_entry import run_entry

    fragments_dir, docs_dir, output_root = _prepare_both(tmp_path)
    result = run_entry(
        mode="both",
        fragments_path=str(fragments_dir),
        docs_path=str(docs_dir),
        output_root=str(output_root),
    )
    assert result["mode"] == "both"
    assert result["stages_run"] == ["a1", "a2"]


def test_run_entry_a1_without_fragments_raises(tmp_path: Path) -> None:
    _scripts_on_path()
    from run_pipeline_entry import run_entry

    with pytest.raises(ValueError):
        run_entry(mode="a1", fragments_path=None, docs_path=None, output_root=str(tmp_path / "out"))


def test_run_entry_both_missing_one_path_raises(tmp_path: Path) -> None:
    _scripts_on_path()
    from run_pipeline_entry import run_entry

    fragments_dir, _docs_dir, output_root = _prepare_both(tmp_path)
    with pytest.raises(ValueError):
        run_entry(
            mode="both",
            fragments_path=str(fragments_dir),
            docs_path=None,
            output_root=str(output_root),
        )
