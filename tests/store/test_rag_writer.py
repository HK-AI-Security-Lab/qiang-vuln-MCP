from __future__ import annotations

from pathlib import Path

from tests.helpers import pick_kwargs, require_attr


def _sample_vectors() -> list[dict]:
    return [
        {
            "vector_id": "vec-001",
            "chunk_id": "chk-001",
            "embedding": [0.1, 0.2, 0.3],
            "metadata": {"knowledge_type": "principle", "doc_id": "doc-001"},
        }
    ]


def _sample_danger_patterns() -> list[dict]:
    return [
        {
            "entry_id": "dp-001",
            "pattern_id": "pat-001",
            "description": "SQL string concat with external input",
            "detection_hints": ["concat query"],
            "exclude_hints": ["prepared statement"],
            "fix_suggestions": ["parameterized query"],
        }
    ]


def test_write_rag_store_persists_file(tmp_path: Path) -> None:
    write_fn = require_attr("store.rag_writer", "write_rag_store")
    output_path = tmp_path / "rag_vectors.jsonl"
    kwargs = pick_kwargs(
        write_fn,
        {
            "vectors": _sample_vectors(),
            "danger_patterns": _sample_danger_patterns(),
            "output_path": output_path,
            "rag_path": output_path,
            "path": output_path,
            "kb_dir": tmp_path,
        },
    )
    write_fn(**kwargs)

    # Either direct file output or kb_dir/rag_vectors.jsonl is acceptable.
    candidate_paths = [output_path, tmp_path / "rag_vectors.jsonl"]
    assert any(p.exists() for p in candidate_paths), "RAG writer should create output file."


def test_write_rag_store_output_not_empty(tmp_path: Path) -> None:
    write_fn = require_attr("store.rag_writer", "write_rag_store")
    output_path = tmp_path / "rag_vectors.jsonl"
    kwargs = pick_kwargs(
        write_fn,
        {
            "vectors": _sample_vectors(),
            "danger_patterns": _sample_danger_patterns(),
            "output_path": output_path,
            "rag_path": output_path,
            "path": output_path,
            "kb_dir": tmp_path,
        },
    )
    write_fn(**kwargs)

    target = output_path if output_path.exists() else tmp_path / "rag_vectors.jsonl"
    assert target.read_text(encoding="utf-8").strip()
