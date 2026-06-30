from __future__ import annotations

import inspect
from pathlib import Path

from tests.helpers import assert_has_keys, pick_kwargs, require_attr


def test_extract_clue_cards_outputs_required_fields(sample_fragment: dict, tmp_path: Path) -> None:
    extract_fn = require_attr("fragment.clue_extractor", "extract_clue_cards")
    kwargs = pick_kwargs(
        extract_fn,
        {
            "fragments": [sample_fragment],
            "records": [sample_fragment],
            "items": [sample_fragment],
            "error_output_path": tmp_path / "clue_errors.jsonl",
        },
    )
    rows = extract_fn(**kwargs)

    assert isinstance(rows, list)
    assert rows, "Expected at least one clue card."
    assert_has_keys(
        rows[0],
        ["clue_id", "fragment_id", "weak_signal", "root_cause", "trigger", "fix_hint", "tech_tags"],
    )


def test_extract_clue_cards_supports_retry_contract() -> None:
    extract_fn = require_attr("fragment.clue_extractor", "extract_clue_cards")
    sig = inspect.signature(extract_fn)
    assert "max_retries" in sig.parameters, "extract_clue_cards should expose max_retries for retry control."

    param = sig.parameters["max_retries"]
    if param.default is not inspect._empty:
        assert param.default >= 1
