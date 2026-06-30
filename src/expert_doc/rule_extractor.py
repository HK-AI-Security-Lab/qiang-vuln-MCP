from __future__ import annotations

from typing import Any

from pipeline.contracts import StructuredRule


def _get_value(item: Any, key: str, default: Any = None) -> Any:
    if isinstance(item, dict):
        return item.get(key, default)
    return getattr(item, key, default)


def _infer_requirement(text: str) -> str:
    lowered = text.lower()
    if "must" in lowered or "必须" in lowered or "shall" in lowered:
        return "must"
    if "may" in lowered or "可以" in lowered:
        return "may"
    return "should"


def _infer_scope(text: str) -> dict[str, list[str]]:
    lowered = text.lower()
    languages: list[str] = []
    for lang in ("python", "java", "go", "cpp", "c++"):
        if lang in lowered:
            languages.append("cpp" if lang == "c++" else lang)
    if not languages:
        languages = ["generic"]
    return {"language": sorted(set(languages))}


def _infer_risk(requirement: str) -> str:
    if requirement == "must":
        return "high"
    if requirement == "may":
        return "low"
    return "medium"


def extract_structured_rules(chunks: list[Any]) -> list[StructuredRule]:
    rules: list[StructuredRule] = []
    for index, chunk in enumerate(chunks, start=1):
        text = str(_get_value(chunk, "chunk_text", "") or "")
        section = str(_get_value(chunk, "section", "") or "Rule")
        requirement = _infer_requirement(text)
        rules.append(
            StructuredRule(
                rule_id=f"rule-{index:03d}",
                title=section,
                scope=_infer_scope(text),
                condition="external_input_before_sink",
                requirement=requirement,
                violation_risk=_infer_risk(requirement),
                description=text,
            )
        )
    return rules

