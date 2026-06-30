from __future__ import annotations

import json
import inspect
from pathlib import Path
from types import SimpleNamespace

import pytest

from tests.helpers import pick_kwargs, require_attr


def _prepare_input(tmp_path: Path) -> tuple[Path, Path, Path]:
    input_root = tmp_path / "data" / "input"
    output_root = tmp_path / "data" / "output"
    fragments_dir = input_root / "fragments"
    docs_dir = input_root / "expert_docs"
    fragments_dir.mkdir(parents=True, exist_ok=True)
    docs_dir.mkdir(parents=True, exist_ok=True)

    fragment_file = fragments_dir / "fragments.jsonl"
    fragment_file.write_text(
        json.dumps(
            {
                "fragment_id": "frag-1",
                "source_type": "commit_diff",
                "source_ref": "repo#123",
                "text": "input reaches SQL query",
                "created_at": "2026-06-29T00:00:00Z",
            }
        )
        + "\n",
        encoding="utf-8",
    )
    (docs_dir / "secure.md").write_text(
        "# Validation\nAll external input must be validated before sink.\n", encoding="utf-8"
    )
    return fragments_dir, docs_dir, output_root


def test_run_offline_pipeline_has_config_based_entry() -> None:
    run_fn = require_attr("pipeline.run_offline_pipeline", "run_offline_pipeline")
    sig = inspect.signature(run_fn)
    assert "config" in sig.parameters or len(sig.parameters) >= 1


def test_run_offline_pipeline_generates_core_outputs(tmp_path: Path) -> None:
    run_fn = require_attr("pipeline.run_offline_pipeline", "run_offline_pipeline")
    fragments_dir, docs_dir, output_root = _prepare_input(tmp_path)

    config = SimpleNamespace(
        fragments_path=fragments_dir,
        docs_path=docs_dir,
        output_root=output_root,
        output_dir=output_root,
        frag_output_dir=output_root / "frag",
        doc_output_dir=output_root / "doc",
        kb_output_dir=output_root / "kb",
    )
    kwargs = pick_kwargs(
        run_fn,
        {
            "config": config,
            "fragments_path": fragments_dir,
            "docs_path": docs_dir,
            "output_root": output_root,
            "output_dir": output_root,
        },
    )
    run_fn(**kwargs)

    expected = [
        output_root / "frag" / "clue_cards.jsonl",
        output_root / "doc" / "semantic_chunks.jsonl",
        output_root / "doc" / "classified_chunks.jsonl",
        output_root / "kb" / "rag_vectors.jsonl",
        output_root / "kb" / "rules.yaml",
        output_root / "kb" / "case_cards.jsonl",
    ]
    missing = [p for p in expected if not p.exists()]
    assert not missing, f"Missing output files: {missing}"


def test_run_offline_pipeline_reports_stage_on_failure(tmp_path: Path) -> None:
    run_fn = require_attr("pipeline.run_offline_pipeline", "run_offline_pipeline")
    missing_fragments_dir = tmp_path / "missing_fragments"
    docs_dir = tmp_path / "missing_docs"
    output_root = tmp_path / "data" / "output"
    config = SimpleNamespace(
        fragments_path=missing_fragments_dir,
        docs_path=docs_dir,
        output_root=output_root,
        output_dir=output_root,
    )
    kwargs = pick_kwargs(
        run_fn,
        {
            "config": config,
            "fragments_path": missing_fragments_dir,
            "docs_path": docs_dir,
            "output_root": output_root,
            "output_dir": output_root,
        },
    )

    with pytest.raises(Exception) as exc:
        run_fn(**kwargs)

    error_text = str(exc.value).lower()
    assert any(tag in error_text for tag in ["a1", "source", "fragments", "input"])
