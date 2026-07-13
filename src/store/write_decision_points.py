from __future__ import annotations

import json
from dataclasses import asdict, is_dataclass
from pathlib import Path
from typing import Any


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
    decision_points_path: str | Path | None = None,
    path: str | Path | None = None,
    kb_dir: str | Path | None = None,
) -> Path:
    if output_path:
        return Path(output_path)
    if decision_points_path:
        return Path(decision_points_path)
    if path:
        return Path(path)
    if kb_dir:
        return Path(kb_dir) / "decision_points.jsonl"
    raise ValueError("write_decision_points_store requires output_path/decision_points_path/path/kb_dir")


def write_decision_points_store(
    decision_points: list[Any],
    output_path: str | Path | None = None,
    decision_points_path: str | Path | None = None,
    path: str | Path | None = None,
    kb_dir: str | Path | None = None,
) -> Path:
    target = _resolve_output_path(
        output_path=output_path,
        decision_points_path=decision_points_path,
        path=path,
        kb_dir=kb_dir,
    )
    target.parent.mkdir(parents=True, exist_ok=True)

    with target.open("w", encoding="utf-8") as fp:
        for item in decision_points:
            fp.write(json.dumps(_to_dict(item), ensure_ascii=False) + "\n")
    return target
