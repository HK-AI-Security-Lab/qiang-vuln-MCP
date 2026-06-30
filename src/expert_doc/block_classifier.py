from __future__ import annotations

from typing import Any


_ALLOWED_LABELS = ("constraint", "principle", "case", "process")


def _get_value(item: Any, key: str, default: Any = None) -> Any:
    if isinstance(item, dict):
        return item.get(key, default)
    return getattr(item, key, default)


def _infer_label(text: str, section: str) -> tuple[str, str]:
    section_lower = section.lower()
    if "constraint" in section_lower or "规则" in section_lower or "约束" in section_lower:
        return "constraint", "section indicates constraint"
    if "case" in section_lower or "案例" in section_lower:
        return "case", "section indicates case"
    if "process" in section_lower or "流程" in section_lower:
        return "process", "section indicates process"
    if "principle" in section_lower or "原理" in section_lower:
        return "principle", "section indicates principle"

    lowered = text.lower()
    if any(token in lowered for token in ("must", "必须", "required", "shall")):
        return "constraint", "contains mandatory language"
    if any(token in lowered for token in ("case", "案例", "incident", "postmortem", "caused")):
        return "case", "contains incident/case signal"
    if any(token in lowered for token in ("process", "流程", "step", "procedure", "review")):
        return "process", "contains procedural language"
    return "principle", "defaulted to principle"


def classify_chunks(chunks: list[Any]) -> dict[str, list[dict[str, Any]]]:
    result: dict[str, list[dict[str, Any]]] = {label: [] for label in _ALLOWED_LABELS}

    for item in chunks:
        chunk_id = str(_get_value(item, "chunk_id", ""))
        doc_id = str(_get_value(item, "doc_id", ""))
        section = str(_get_value(item, "section", ""))
        chunk_text = str(_get_value(item, "chunk_text", "") or "")

        label, reason = _infer_label(chunk_text, section)
        if label not in result:
            raise ValueError(f"Unsupported knowledge type: {label}")

        result[label].append(
            {
                "chunk_id": chunk_id,
                "doc_id": doc_id,
                "section": section,
                "chunk_text": chunk_text,
                "knowledge_type": label,
                "reason": reason,
            }
        )

    return result

