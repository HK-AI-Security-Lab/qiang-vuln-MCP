from __future__ import annotations

from typing import Any

from pipeline.contracts import VulnCaseCard


def _get_value(item: Any, key: str, default: Any = None) -> Any:
    if isinstance(item, dict):
        return item.get(key, default)
    return getattr(item, key, default)


def _infer_fix(text: str) -> str:
    lowered = text.lower()
    if "prepared" in lowered or "parameterized" in lowered:
        return "replace with prepared statement"
    return "add validation and sanitize input before sink"


def _infer_root_cause(text: str) -> str:
    lowered = text.lower()
    if "concat" in lowered:
        return "unsafe string concatenation"
    if "input" in lowered and "validat" not in lowered:
        return "missing input validation"
    return "insufficient defensive checks"


def build_case_cards(chunks: list[Any]) -> list[VulnCaseCard]:
    cards: list[VulnCaseCard] = []
    for index, chunk in enumerate(chunks, start=1):
        text = str(_get_value(chunk, "chunk_text", "") or "")
        cards.append(
            VulnCaseCard(
                case_id=f"case-{index:03d}",
                trigger_condition="query built by string concat"
                if "concat" in text.lower()
                else "unsafe data reaches sink",
                root_cause=_infer_root_cause(text),
                fix=_infer_fix(text),
                exclude_conditions=["sanitizer exists and verified"],
                source_text=text,
            )
        )
    return cards

