from __future__ import annotations

from tests.helpers import assert_has_keys, get_value, pick_kwargs, require_attr


def _case_chunks() -> list[dict]:
    return [
        {
            "chunk_id": "chk-101",
            "doc_id": "doc-001",
            "section": "SQL Injection Case",
            "chunk_text": "String concat used for SQL caused injection. Fix with prepared statements.",
        }
    ]


def test_build_case_cards_outputs_required_fields() -> None:
    build_fn = require_attr("expert_doc.case_card_builder", "build_case_cards")
    kwargs = pick_kwargs(build_fn, {"case_chunks": _case_chunks(), "chunks": _case_chunks(), "items": _case_chunks()})
    rows = build_fn(**kwargs)

    assert isinstance(rows, list)
    assert rows
    assert_has_keys(rows[0], ["case_id", "trigger_condition", "root_cause", "fix", "exclude_conditions"])


def test_build_case_cards_exclude_conditions_is_list() -> None:
    build_fn = require_attr("expert_doc.case_card_builder", "build_case_cards")
    kwargs = pick_kwargs(build_fn, {"case_chunks": _case_chunks(), "chunks": _case_chunks(), "items": _case_chunks()})
    rows = build_fn(**kwargs)

    exclude_conditions = get_value(rows[0], "exclude_conditions")
    assert isinstance(exclude_conditions, list)
