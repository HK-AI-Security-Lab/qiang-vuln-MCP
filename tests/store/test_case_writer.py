from __future__ import annotations

from pathlib import Path

from tests.helpers import pick_kwargs, require_attr


def _sample_cases() -> list[dict]:
    return [
        {
            "case_id": "case-001",
            "trigger_condition": "query built by string concat",
            "root_cause": "no parameterized execution",
            "fix": "replace with prepared statement",
            "exclude_conditions": ["sanitizer verified"],
        }
    ]


def _sample_danger_patterns() -> list[dict]:
    return [
        {
            "entry_id": "dp-001",
            "pattern_id": "pat-001",
            "description": "Unsafe query concat",
            "detection_hints": ["concat query"],
            "exclude_hints": ["parameterized query"],
            "fix_suggestions": ["prepared statement"],
        }
    ]


def test_write_case_store_persists_case_cards(tmp_path: Path) -> None:
    write_fn = require_attr("store.case_writer", "write_case_store")
    output_path = tmp_path / "case_cards.jsonl"
    kwargs = pick_kwargs(
        write_fn,
        {
            "cases": _sample_cases(),
            "danger_patterns": _sample_danger_patterns(),
            "output_path": output_path,
            "case_path": output_path,
            "path": output_path,
            "kb_dir": tmp_path,
        },
    )
    write_fn(**kwargs)

    candidate_paths = [output_path, tmp_path / "case_cards.jsonl"]
    assert any(p.exists() for p in candidate_paths), "Case writer should create case_cards.jsonl."


def test_write_case_store_output_not_empty(tmp_path: Path) -> None:
    write_fn = require_attr("store.case_writer", "write_case_store")
    output_path = tmp_path / "case_cards.jsonl"
    kwargs = pick_kwargs(
        write_fn,
        {
            "cases": _sample_cases(),
            "danger_patterns": _sample_danger_patterns(),
            "output_path": output_path,
            "case_path": output_path,
            "path": output_path,
            "kb_dir": tmp_path,
        },
    )
    write_fn(**kwargs)

    target = output_path if output_path.exists() else tmp_path / "case_cards.jsonl"
    assert target.read_text(encoding="utf-8").strip()
