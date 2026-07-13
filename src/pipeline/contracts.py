from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Mapping

SCHEMA_VERSION = "1.0.0"


@dataclass
class HistoricalFragment:
    fragment_id: str
    source_type: str
    source_ref: str
    text: str
    created_at: str


@dataclass
class ExpertDocument:
    doc_id: str
    title: str
    path: str
    content: str


@dataclass
class ClueCard:
    clue_id: str
    fragment_id: str
    weak_signal: str
    root_cause: str
    trigger: str
    fix_hint: str
    tech_tags: list[str] = field(default_factory=list)


@dataclass
class GenericPattern:
    pattern_id: str
    theme: str
    abstract_cause: str
    representative_clues: list[str] = field(default_factory=list)
    tags: list[str] = field(default_factory=list)


@dataclass
class DangerPatternEntry:
    entry_id: str
    pattern_id: str
    description: str
    detection_hints: list[str] = field(default_factory=list)
    exclude_hints: list[str] = field(default_factory=list)
    fix_suggestions: list[str] = field(default_factory=list)


@dataclass
class SemanticChunk:
    chunk_id: str
    doc_id: str
    section: str
    chunk_text: str


@dataclass
class ClassifiedChunk:
    chunk_id: str
    knowledge_type: str
    reason: str


@dataclass
class StructuredRule:
    rule_id: str
    title: str
    scope: dict[str, Any] = field(default_factory=dict)
    condition: str = ""
    requirement: str = "should"
    violation_risk: str = "medium"
    description: str = ""


@dataclass
class VulnCaseCard:
    case_id: str
    trigger_condition: str
    root_cause: str
    fix: str
    exclude_conditions: list[str] = field(default_factory=list)
    source_text: str = ""


@dataclass
class VectorRecord:
    vector_id: str
    chunk_id: str
    embedding: list[float] = field(default_factory=list)
    metadata: dict[str, Any] = field(default_factory=dict)


@dataclass
class DecisionPoint:
    id: str
    source_refs: list[str] = field(default_factory=list)
    subsystem: str = ""
    vuln_type: str = ""
    trigger_observation: str = ""
    hypothesis: str = ""
    recommended_actions: list[dict[str, str]] = field(default_factory=list)
    evidence_required: list[str] = field(default_factory=list)
    deprioritize_when: list[str] = field(default_factory=list)
    confidence: float = 0.0
    cve_id: str = ""


_LEGACY_FIELD_ALIASES: dict[str, dict[str, str]] = {
    "HistoricalFragment": {
        "id": "fragment_id",
        "source": "source_ref",
        "createdAt": "created_at",
    },
    "ExpertDocument": {
        "id": "doc_id",
        "file_path": "path",
        "body": "content",
    },
    "StructuredRule": {
        "id": "rule_id",
        "risk": "violation_risk",
        "level": "requirement",
    },
    "VulnCaseCard": {
        "id": "case_id",
        "fix_hint": "fix",
        "exclude_hints": "exclude_conditions",
    },
    "VectorRecord": {
        "id": "vector_id",
        "meta": "metadata",
        "vector": "embedding",
    },
    "DecisionPoint": {
        "decision_id": "id",
        "source_ref": "source_refs",
    },
}


def _resolve_target_name(target_type: str | type | None) -> str | None:
    if target_type is None:
        return None
    if isinstance(target_type, str):
        return target_type
    return getattr(target_type, "__name__", None)


def load_legacy_record(record: Mapping[str, Any], target_type: str | type | None = None) -> dict[str, Any]:
    """
    Normalize legacy record keys to current schema keys.

    This keeps stage-5 backward-compatibility test expectations stable while
    staying lightweight for MVP.
    """
    normalized = dict(record)
    target_name = _resolve_target_name(target_type)
    if not target_name:
        return normalized

    alias_map = _LEGACY_FIELD_ALIASES.get(target_name, {})
    for old_key, new_key in alias_map.items():
        if old_key in normalized and new_key not in normalized:
            normalized[new_key] = normalized.pop(old_key)
    return normalized


__all__ = [
    "SCHEMA_VERSION",
    "HistoricalFragment",
    "ExpertDocument",
    "ClueCard",
    "GenericPattern",
    "DangerPatternEntry",
    "SemanticChunk",
    "ClassifiedChunk",
    "StructuredRule",
    "VulnCaseCard",
    "VectorRecord",
    "DecisionPoint",
    "load_legacy_record",
]

