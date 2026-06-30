from __future__ import annotations

from tests.helpers import assert_has_keys, get_value, pick_kwargs, require_attr


def _embed_chunks() -> list[dict]:
    return [
        {
            "chunk_id": "chk-201",
            "doc_id": "doc-001",
            "section": "Principle",
            "chunk_text": "Prefer allowlist validation for all external input.",
            "knowledge_type": "principle",
        },
        {
            "chunk_id": "chk-202",
            "doc_id": "doc-001",
            "section": "Process",
            "chunk_text": "Review each sink path before release.",
            "knowledge_type": "process",
        },
    ]


def test_embed_chunks_outputs_required_fields() -> None:
    embed_fn = require_attr("expert_doc.vector_embedder", "embed_chunks")
    kwargs = pick_kwargs(embed_fn, {"chunks": _embed_chunks(), "items": _embed_chunks()})
    rows = embed_fn(**kwargs)

    assert isinstance(rows, list)
    assert rows
    assert_has_keys(rows[0], ["vector_id", "chunk_id", "embedding", "metadata"])
    metadata = get_value(rows[0], "metadata")
    assert isinstance(metadata, dict)
    assert metadata.get("embedding_provider") == "hash"


def test_embed_chunks_embedding_dimensions_are_consistent() -> None:
    embed_fn = require_attr("expert_doc.vector_embedder", "embed_chunks")
    kwargs = pick_kwargs(embed_fn, {"chunks": _embed_chunks(), "items": _embed_chunks()})
    rows = embed_fn(**kwargs)

    lengths = [len(get_value(r, "embedding")) for r in rows]
    assert all(length > 0 for length in lengths)
    assert len(set(lengths)) == 1, "All vector lengths should be identical."
