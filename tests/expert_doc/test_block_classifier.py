from __future__ import annotations

from tests.helpers import get_value, pick_kwargs, require_attr


def _sample_chunks() -> list[dict]:
    return [
        {
            "chunk_id": "chk-001",
            "doc_id": "doc-001",
            "section": "constraint",
            "chunk_text": "All external input must be validated before sink.",
        },
        {
            "chunk_id": "chk-002",
            "doc_id": "doc-001",
            "section": "case",
            "chunk_text": "String concat query caused SQL injection.",
        },
    ]


def test_classify_chunks_returns_expected_categories() -> None:
    classify_fn = require_attr("expert_doc.block_classifier", "classify_chunks")
    kwargs = pick_kwargs(
        classify_fn,
        {"chunks": _sample_chunks(), "semantic_chunks": _sample_chunks(), "items": _sample_chunks()},
    )
    result = classify_fn(**kwargs)

    assert isinstance(result, dict)
    expected = {"constraint", "principle", "case", "process"}
    assert expected.issubset(set(result.keys()))


def test_classify_chunks_outputs_valid_labels() -> None:
    classify_fn = require_attr("expert_doc.block_classifier", "classify_chunks")
    kwargs = pick_kwargs(
        classify_fn,
        {"chunks": _sample_chunks(), "semantic_chunks": _sample_chunks(), "items": _sample_chunks()},
    )
    result = classify_fn(**kwargs)

    allowed = {"constraint", "principle", "case", "process"}
    for label, rows in result.items():
        assert label in allowed
        for row in rows:
            assert get_value(row, "chunk_id"), "classified row must keep chunk_id"
