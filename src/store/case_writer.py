from __future__ import annotations

import json
from dataclasses import asdict, is_dataclass
from pathlib import Path
from typing import Any


def _get_value(item: Any, key: str, default: Any = None) -> Any:
    if isinstance(item, dict):
        return item.get(key, default)
    return getattr(item, key, default)


def _to_dict(item: Any) -> dict[str, Any]:
    if isinstance(item, dict):
        return dict(item)
    if is_dataclass(item):
        return asdict(item)
    if hasattr(item, "__dict__"):
        return dict(item.__dict__)
    return {"value": str(item)}


def _resolve_output_path(
    output_path: str | Path | None = None,
    case_path: str | Path | None = None,
    path: str | Path | None = None,
    kb_dir: str | Path | None = None,
) -> Path:
    if output_path:
        return Path(output_path)
    if case_path:
        return Path(case_path)
    if path:
        return Path(path)
    if kb_dir:
        return Path(kb_dir) / "case_cards.jsonl"
    raise ValueError("write_case_store requires output_path/case_path/path/kb_dir")


def write_case_store(
    cases: list[Any],
    danger_patterns: list[Any],
    output_path: str | Path | None = None,
    case_path: str | Path | None = None,
    path: str | Path | None = None,
    kb_dir: str | Path | None = None,
) -> Path:
    target = _resolve_output_path(output_path=output_path, case_path=case_path, path=path, kb_dir=kb_dir)
    target.parent.mkdir(parents=True, exist_ok=True)

    records = [_to_dict(case) for case in cases]
    for idx, pattern in enumerate(danger_patterns, start=1):
        records.append(
            {
                "case_id": f"pattern-case-{idx:03d}",
                "trigger_condition": "danger pattern matched",
                "root_cause": str(_get_value(pattern, "description", "unknown")),
                "fix": ", ".join(_get_value(pattern, "fix_suggestions", []) or ["add validation"]),
                "exclude_conditions": _get_value(pattern, "exclude_hints", []) or [],
            }
        )

    with target.open("w", encoding="utf-8") as fp:
        for row in records:
            fp.write(json.dumps(row, ensure_ascii=False) + "\n")
    return target

