from __future__ import annotations

from typing import Any

from pipeline.contracts import DangerPatternEntry


def _get_value(item: Any, key: str, default: Any = None) -> Any:
    if isinstance(item, dict):
        return item.get(key, default)
    return getattr(item, key, default)


def _default_hints(tags: list[str]) -> tuple[list[str], list[str], list[str]]:
    lowered = {t.lower() for t in tags}
    if "injection" in lowered or "sql" in lowered:
        return (
            ["trace tainted input to query/sink API", "detect string concatenation near database calls"],
            ["prepared statement is already enforced", "input validated by allowlist"],
            ["replace concat with parameterized query", "validate and sanitize external input"],
        )
    return (
        ["trace sensitive sink usage in call chain"],
        ["explicit sanitizer confirmed on path"],
        ["add validation before sink"],
    )


def build_danger_pattern_entries(generic_patterns: list[Any]) -> list[DangerPatternEntry]:
    entries: list[DangerPatternEntry] = []
    for idx, pattern in enumerate(generic_patterns, start=1):
        pattern_id = str(_get_value(pattern, "pattern_id", f"pat-{idx:02d}"))
        tags = [str(t) for t in (_get_value(pattern, "tags", []) or [])]
        theme = str(_get_value(pattern, "theme", "通用风险模式"))
        detect, exclude, fixes = _default_hints(tags)

        entries.append(
            DangerPatternEntry(
                entry_id=f"dp-{idx:02d}",
                pattern_id=pattern_id,
                description=theme,
                detection_hints=detect,
                exclude_hints=exclude,
                fix_suggestions=fixes,
            )
        )
    return entries

