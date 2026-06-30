from __future__ import annotations

import json
from datetime import datetime
from pathlib import Path

from tests.helpers import assert_has_keys, get_value, pick_kwargs, require_attr


def _write_fragment_file(path: Path) -> None:
    rows = [
        {
            "fragment_id": "frag-0001",
            "source_type": "commit_diff",
            "source_ref": "repo#abc123",
            "text": "raw fragment text",
            "created_at": "2026-06-29T00:00:00Z",
        }
    ]
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text("\n".join(json.dumps(r) for r in rows), encoding="utf-8")


def test_load_historical_fragments_parses_records(tmp_path: Path) -> None:
    fragment_file = tmp_path / "fragments.jsonl"
    _write_fragment_file(fragment_file)

    load_fn = require_attr("source.load_fragments", "load_historical_fragments")
    kwargs = pick_kwargs(load_fn, {"fragments_path": fragment_file, "path": fragment_file})
    rows = load_fn(**kwargs)

    assert rows, "Expected at least one parsed fragment."
    first = rows[0]
    assert_has_keys(first, ["fragment_id", "source_type", "source_ref", "text", "created_at"])


def test_load_historical_fragments_created_at_is_iso8601(tmp_path: Path) -> None:
    fragment_file = tmp_path / "fragments.jsonl"
    _write_fragment_file(fragment_file)

    load_fn = require_attr("source.load_fragments", "load_historical_fragments")
    kwargs = pick_kwargs(load_fn, {"fragments_path": fragment_file, "path": fragment_file})
    rows = load_fn(**kwargs)
    created_at = get_value(rows[0], "created_at")

    parsed = datetime.fromisoformat(str(created_at).replace("Z", "+00:00"))
    assert parsed.year == 2026


def test_load_historical_fragments_handles_empty_input(tmp_path: Path) -> None:
    empty_file = tmp_path / "empty.jsonl"
    empty_file.write_text("", encoding="utf-8")

    load_fn = require_attr("source.load_fragments", "load_historical_fragments")
    kwargs = pick_kwargs(load_fn, {"fragments_path": empty_file, "path": empty_file})
    rows = load_fn(**kwargs)

    assert isinstance(rows, list)
