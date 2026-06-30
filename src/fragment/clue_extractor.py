from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from pipeline.contracts import ClueCard


def _get_value(item: Any, key: str, default: Any = None) -> Any:
    if isinstance(item, dict):
        return item.get(key, default)
    return getattr(item, key, default)


def _infer_tags(text: str) -> list[str]:
    lowered = text.lower()
    tags: list[str] = []
    if "sql" in lowered or "query" in lowered:
        tags.extend(["injection", "sql"])
    if "input" in lowered:
        tags.append("input-validation")
    if not tags:
        tags.append("security")
    return sorted(set(tags))


def _extract_single_clue(item: Any, index: int) -> ClueCard:
    text = str(_get_value(item, "text", "") or "")
    fragment_id = str(_get_value(item, "fragment_id", f"frag-{index:04d}"))
    has_input = "input" in text.lower()
    has_sink = any(token in text.lower() for token in ("sql", "query", "sink"))

    weak_signal = "unvalidated input reaches sink" if has_input and has_sink else "potential risky data flow"
    root_cause = "missing validation" if has_input else "insufficient sanitization"
    trigger = "external request parameter" if has_input else "runtime data path"
    fix_hint = "add allowlist validation before sensitive sink"

    return ClueCard(
        clue_id=f"clue-{index:04d}",
        fragment_id=fragment_id,
        weak_signal=weak_signal,
        root_cause=root_cause,
        trigger=trigger,
        fix_hint=fix_hint,
        tech_tags=_infer_tags(text),
    )


def _append_error(error_output_path: Path, item: Any, reason: str) -> None:
    error_output_path.parent.mkdir(parents=True, exist_ok=True)
    row = {"reason": reason, "item": item if isinstance(item, dict) else str(item)}
    with error_output_path.open("a", encoding="utf-8") as fp:
        fp.write(json.dumps(row, ensure_ascii=False) + "\n")


def extract_clue_cards(
    fragments: list[Any], *, max_retries: int = 1, error_output_path: str | Path | None = None
) -> list[ClueCard]:
    """
    MVP clue extraction.

    In this phase we use deterministic rules as a stable baseline. The retry
    parameter is preserved for later LLM-based extraction.
    """
    retries = max(1, int(max_retries))
    errors_path = Path(error_output_path) if error_output_path else None

    cards: list[ClueCard] = []
    for index, item in enumerate(fragments, start=1):
        last_error: Exception | None = None
        for _ in range(retries):
            try:
                card = _extract_single_clue(item, index)
                cards.append(card)
                last_error = None
                break
            except Exception as exc:  # pragma: no cover - defensive branch
                last_error = exc
        if last_error and errors_path:
            _append_error(errors_path, item, str(last_error))

    return cards

