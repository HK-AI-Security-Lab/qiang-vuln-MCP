from __future__ import annotations

from tests.helpers import assert_has_keys, get_value, pick_kwargs, require_attr


def _sample_patterns() -> list[dict]:
    return [
        {
            "pattern_id": "pat-01",
            "theme": "input validation missing",
            "abstract_cause": "tainted data reaches sink",
            "representative_clues": ["clue-1"],
            "tags": ["injection"],
        }
    ]


def test_build_danger_pattern_entries_outputs_required_fields() -> None:
    build_fn = require_attr("fragment.pattern_library_builder", "build_danger_pattern_entries")
    kwargs = pick_kwargs(
        build_fn,
        {"generic_patterns": _sample_patterns(), "patterns": _sample_patterns(), "items": _sample_patterns()},
    )
    rows = build_fn(**kwargs)

    assert isinstance(rows, list)
    assert rows, "Expected at least one danger pattern entry."
    assert_has_keys(
        rows[0],
        ["entry_id", "pattern_id", "description", "detection_hints", "exclude_hints", "fix_suggestions"],
    )


def test_build_danger_pattern_entries_has_non_empty_hints() -> None:
    build_fn = require_attr("fragment.pattern_library_builder", "build_danger_pattern_entries")
    kwargs = pick_kwargs(
        build_fn,
        {"generic_patterns": _sample_patterns(), "patterns": _sample_patterns(), "items": _sample_patterns()},
    )
    rows = build_fn(**kwargs)

    first = rows[0]
    detection_hints = get_value(first, "detection_hints")
    exclude_hints = get_value(first, "exclude_hints")
    assert isinstance(detection_hints, list) and detection_hints
    assert isinstance(exclude_hints, list)
