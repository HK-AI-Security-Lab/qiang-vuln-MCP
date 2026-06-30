from __future__ import annotations

import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from pipeline.contracts import HistoricalFragment


def _utc_now_iso() -> str:
    return datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")


def _normalize_created_at(value: Any) -> str:
    if value is None:
        return _utc_now_iso()

    text = str(value).strip()
    if not text:
        return _utc_now_iso()

    try:
        dt = datetime.fromisoformat(text.replace("Z", "+00:00"))
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=timezone.utc)
        return dt.astimezone(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    except ValueError:
        return _utc_now_iso()


def _iter_fragment_files(path: Path) -> list[Path]:
    if path.is_file():
        return [path]
    if not path.is_dir():
        return []

    files = sorted(path.rglob("*.jsonl"))
    if files:
        return files
    return sorted(path.rglob("*.json"))


def _to_fragment(raw: dict[str, Any], *, index: int, source_ref_fallback: str) -> HistoricalFragment:
    fragment_id = str(raw.get("fragment_id") or f"frag-{index:04d}")
    source_type = str(raw.get("source_type") or "unknown")
    source_ref = str(raw.get("source_ref") or source_ref_fallback)
    text = str(raw.get("text") or "")
    created_at = _normalize_created_at(raw.get("created_at"))
    return HistoricalFragment(
        fragment_id=fragment_id,
        source_type=source_type,
        source_ref=source_ref,
        text=text,
        created_at=created_at,
    )


def load_historical_fragments(fragments_path: str | Path) -> list[HistoricalFragment]:
    path = Path(fragments_path)
    if not path.exists():
        raise FileNotFoundError(f"Fragments input path does not exist: {path}")

    files = _iter_fragment_files(path)
    if not files:
        return []

    results: list[HistoricalFragment] = []
    running_index = 1
    for file_path in files:
        text = file_path.read_text(encoding="utf-8", errors="ignore")
        if not text.strip():
            continue

        for line in text.splitlines():
            if not line.strip():
                continue
            try:
                row = json.loads(line)
            except json.JSONDecodeError:
                continue
            if not isinstance(row, dict):
                continue
            results.append(_to_fragment(row, index=running_index, source_ref_fallback=str(file_path)))
            running_index += 1

    return results

