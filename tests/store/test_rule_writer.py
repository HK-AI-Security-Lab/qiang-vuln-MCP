from __future__ import annotations

from pathlib import Path

from tests.helpers import pick_kwargs, require_attr


def _sample_rules() -> list[dict]:
    return [
        {
            "rule_id": "rule-001",
            "title": "Validate external input",
            "scope": {"language": ["python"]},
            "condition": "external_input_before_sink",
            "requirement": "must",
            "violation_risk": "high",
        }
    ]


def _sample_danger_patterns() -> list[dict]:
    return [
        {
            "entry_id": "dp-001",
            "pattern_id": "pat-001",
            "description": "Input reaches sink without validation",
            "detection_hints": ["sink call"],
            "exclude_hints": ["validated"],
            "fix_suggestions": ["add allowlist validation"],
        }
    ]


def test_write_rule_store_persists_yaml(tmp_path: Path) -> None:
    write_fn = require_attr("store.rule_writer", "write_rule_store")
    output_path = tmp_path / "rules.yaml"
    kwargs = pick_kwargs(
        write_fn,
        {
            "rules": _sample_rules(),
            "danger_patterns": _sample_danger_patterns(),
            "output_path": output_path,
            "rule_path": output_path,
            "path": output_path,
            "kb_dir": tmp_path,
        },
    )
    write_fn(**kwargs)

    candidate_paths = [output_path, tmp_path / "rules.yaml"]
    assert any(p.exists() for p in candidate_paths), "Rule writer should create rules.yaml."


def test_write_rule_store_has_requirement_levels(tmp_path: Path) -> None:
    write_fn = require_attr("store.rule_writer", "write_rule_store")
    output_path = tmp_path / "rules.yaml"
    kwargs = pick_kwargs(
        write_fn,
        {
            "rules": _sample_rules(),
            "danger_patterns": _sample_danger_patterns(),
            "output_path": output_path,
            "rule_path": output_path,
            "path": output_path,
            "kb_dir": tmp_path,
        },
    )
    write_fn(**kwargs)

    target = output_path if output_path.exists() else tmp_path / "rules.yaml"
    text = target.read_text(encoding="utf-8")
    assert "must" in text or "should" in text or "may" in text
