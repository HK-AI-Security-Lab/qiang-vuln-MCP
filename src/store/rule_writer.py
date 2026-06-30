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
    rule_path: str | Path | None = None,
    path: str | Path | None = None,
    kb_dir: str | Path | None = None,
) -> Path:
    if output_path:
        return Path(output_path)
    if rule_path:
        return Path(rule_path)
    if path:
        return Path(path)
    if kb_dir:
        return Path(kb_dir) / "rules.yaml"
    raise ValueError("write_rule_store requires output_path/rule_path/path/kb_dir")


def _yaml_double_quoted(text: str) -> str:
    """Emit a YAML double-quoted scalar (JSON strings are a valid subset)."""
    collapsed = " ".join(str(text).splitlines()).strip()
    return json.dumps(collapsed, ensure_ascii=False)


def _dump_rule_block(rule: dict[str, Any]) -> str:
    scope = rule.get("scope", {}) or {}
    languages = scope.get("language", [])
    lang_text = ", ".join(str(x) for x in languages) if languages else "generic"
    lines = [
        f"- rule_id: {rule.get('rule_id', '')}",
        f"  title: {_yaml_double_quoted(rule.get('title', ''))}",
        "  scope:",
        f"    language: [{lang_text}]",
        f"  condition: {rule.get('condition', '')}",
        f"  requirement: {rule.get('requirement', 'should')}",
        f"  violation_risk: {rule.get('violation_risk', 'medium')}",
    ]
    description = rule.get("description", "") or ""
    if str(description).strip():
        lines.append(f"  description: {_yaml_double_quoted(description)}")
    return "\n".join(lines)


def write_rule_store(
    rules: list[Any],
    danger_patterns: list[Any],
    output_path: str | Path | None = None,
    rule_path: str | Path | None = None,
    path: str | Path | None = None,
    kb_dir: str | Path | None = None,
) -> Path:
    target = _resolve_output_path(output_path=output_path, rule_path=rule_path, path=path, kb_dir=kb_dir)
    target.parent.mkdir(parents=True, exist_ok=True)

    merged_rules = [_to_dict(rule) for rule in rules]
    for idx, pattern in enumerate(danger_patterns, start=1):
        merged_rules.append(
            {
                "rule_id": f"rule-dp-{idx:03d}",
                "title": str(_get_value(pattern, "description", "danger pattern rule")),
                "scope": {"language": ["generic"]},
                "condition": "potential_pattern_match",
                "requirement": "should",
                "violation_risk": "medium",
                "description": str(_get_value(pattern, "description", "")),
            }
        )

    content = "\n".join(_dump_rule_block(rule) for rule in merged_rules)
    target.write_text(content + ("\n" if content else ""), encoding="utf-8")
    return target

