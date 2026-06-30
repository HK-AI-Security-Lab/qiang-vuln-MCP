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
    rag_path: str | Path | None = None,
    path: str | Path | None = None,
    kb_dir: str | Path | None = None,
) -> Path:
    if output_path:
        return Path(output_path)
    if rag_path:
        return Path(rag_path)
    if path:
        return Path(path)
    if kb_dir:
        return Path(kb_dir) / "rag_vectors.jsonl"
    raise ValueError("write_rag_store requires output_path/rag_path/path/kb_dir")


def write_rag_store(
    vectors: list[Any],
    danger_patterns: list[Any],
    output_path: str | Path | None = None,
    rag_path: str | Path | None = None,
    path: str | Path | None = None,
    kb_dir: str | Path | None = None,
) -> Path:
    target = _resolve_output_path(output_path=output_path, rag_path=rag_path, path=path, kb_dir=kb_dir)
    target.parent.mkdir(parents=True, exist_ok=True)

    records = [_to_dict(v) for v in vectors]
    for idx, pattern in enumerate(danger_patterns, start=1):
        records.append(
            {
                "vector_id": f"pattern-desc-{idx:03d}",
                "chunk_id": str(_get_value(pattern, "pattern_id", f"pat-{idx:03d}")),
                "embedding": [],
                "metadata": {
                    "knowledge_type": "danger_pattern",
                    "description": str(_get_value(pattern, "description", "")),
                },
            }
        )

    with target.open("w", encoding="utf-8") as fp:
        for row in records:
            fp.write(json.dumps(row, ensure_ascii=False) + "\n")
    return target

