from __future__ import annotations

from tests.helpers import assert_has_keys, get_value, pick_kwargs, require_attr


def _sample_docs() -> list[dict]:
    return [
        {
            "doc_id": "doc-001",
            "title": "Guide",
            "path": "secure.md",
            "content": (
                "# Input Validation\n"
                "All input must be validated.\n\n"
                "## SQL Case\n"
                "String concat in SQL query leads to injection.\n"
            ),
        }
    ]


def test_build_semantic_chunks_outputs_required_fields() -> None:
    build_fn = require_attr("expert_doc.semantic_slicer", "build_semantic_chunks")
    kwargs = pick_kwargs(build_fn, {"docs": _sample_docs(), "documents": _sample_docs(), "items": _sample_docs()})
    rows = build_fn(**kwargs)

    assert isinstance(rows, list)
    assert rows
    assert_has_keys(rows[0], ["chunk_id", "doc_id", "section", "chunk_text"])


def test_build_semantic_chunks_chunk_ids_are_unique() -> None:
    build_fn = require_attr("expert_doc.semantic_slicer", "build_semantic_chunks")
    kwargs = pick_kwargs(build_fn, {"docs": _sample_docs(), "documents": _sample_docs(), "items": _sample_docs()})
    rows = build_fn(**kwargs)

    chunk_ids = [get_value(x, "chunk_id") for x in rows]
    assert len(chunk_ids) == len(set(chunk_ids))
