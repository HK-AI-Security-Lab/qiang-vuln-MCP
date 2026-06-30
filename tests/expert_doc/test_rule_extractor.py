from __future__ import annotations

from tests.helpers import assert_has_keys, get_value, pick_kwargs, require_attr


def _constraint_chunks() -> list[dict]:
    return [
        {
            "chunk_id": "chk-001",
            "doc_id": "doc-001",
            "section": "Input Validation",
            "chunk_text": "All external input must be validated before database query sink.",
        }
    ]


def test_extract_structured_rules_outputs_required_fields() -> None:
    extract_fn = require_attr("expert_doc.rule_extractor", "extract_structured_rules")
    kwargs = pick_kwargs(
        extract_fn,
        {
            "constraint_chunks": _constraint_chunks(),
            "chunks": _constraint_chunks(),
            "items": _constraint_chunks(),
        },
    )
    rows = extract_fn(**kwargs)

    assert isinstance(rows, list)
    assert rows
    assert_has_keys(rows[0], ["rule_id", "title", "scope", "condition", "requirement", "violation_risk"])


def test_extract_structured_rules_requirement_level_is_controlled() -> None:
    extract_fn = require_attr("expert_doc.rule_extractor", "extract_structured_rules")
    kwargs = pick_kwargs(
        extract_fn,
        {
            "constraint_chunks": _constraint_chunks(),
            "chunks": _constraint_chunks(),
            "items": _constraint_chunks(),
        },
    )
    rows = extract_fn(**kwargs)
    requirement = get_value(rows[0], "requirement")
    assert requirement in {"must", "should", "may"}
