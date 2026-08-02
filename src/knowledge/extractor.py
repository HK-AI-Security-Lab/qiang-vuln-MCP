"""Injected LLM candidate extraction; no cloud backend is provided by default."""

from __future__ import annotations

from hashlib import sha256
import math
from typing import Any, Dict, List, Protocol, Sequence

from .contracts import CandidateKnowledgeCard, SourceReference, SourceSnapshot, StructuralBlock


class LLMBackend(Protocol):
    """Minimal injected interface for deterministic or externally hosted backends."""

    model_id: str

    def generate(
        self,
        snapshot: SourceSnapshot,
        blocks: Sequence[StructuralBlock],
        *,
        prompt_id: str,
        prompt_text: str,
    ) -> List[Dict[str, Any]]:
        ...


def _string_list(value: Any) -> List[str]:
    if not isinstance(value, list):
        return []
    return [item.strip() for item in value if isinstance(item, str) and item.strip()]


def _source_references(value: Any) -> List[SourceReference]:
    if not isinstance(value, list):
        return []
    references: List[SourceReference] = []
    for item in value:
        if not isinstance(item, dict):
            continue
        snapshot_hash = item.get("snapshot_hash")
        block_id = item.get("block_id")
        if isinstance(snapshot_hash, str) and isinstance(block_id, str):
            references.append(
                SourceReference(snapshot_hash=snapshot_hash, block_id=block_id)
            )
    return references


def _json_safe(value: Any) -> Any:
    if isinstance(value, float) and not math.isfinite(value):
        if math.isnan(value):
            return "NaN"
        return "Infinity" if value > 0 else "-Infinity"
    if isinstance(value, dict):
        return {str(key): _json_safe(item) for key, item in value.items()}
    if isinstance(value, list):
        return [_json_safe(item) for item in value]
    return value


class CandidateExtractor:
    def __init__(
        self,
        backend: LLMBackend,
        *,
        prompt_id: str,
        prompt_text: str,
    ) -> None:
        self.backend = backend
        self.prompt_id = prompt_id
        self.prompt_text = prompt_text
        self.prompt_hash = sha256(prompt_text.encode("utf-8")).hexdigest()

    def extract(
        self,
        snapshot: SourceSnapshot,
        blocks: Sequence[StructuralBlock],
    ) -> List[CandidateKnowledgeCard]:
        payloads = self.backend.generate(
            snapshot,
            blocks,
            prompt_id=self.prompt_id,
            prompt_text=self.prompt_text,
        )
        candidates: List[CandidateKnowledgeCard] = []
        for payload in payloads:
            raw_payload: Any = _json_safe(payload)
            if not isinstance(payload, dict):
                payload = {}
            statement = payload.get("statement")
            normalized_statement = statement.strip() if isinstance(statement, str) else ""
            knowledge_type = payload.get("knowledge_type")
            normalized_knowledge_type = (
                knowledge_type.strip() if isinstance(knowledge_type, str) else ""
            )
            confidence = payload.get("confidence", 0.0)
            try:
                normalized_confidence = float(confidence)
            except (TypeError, ValueError):
                normalized_confidence = 0.0
            confidence_valid = (
                math.isfinite(normalized_confidence)
                and 0.0 <= normalized_confidence <= 1.0
            )
            if not confidence_valid:
                normalized_confidence = 0.0
            candidates.append(
                CandidateKnowledgeCard(
                    statement=normalized_statement,
                    knowledge_type=normalized_knowledge_type,
                    applicability=_string_list(payload.get("applicability")),
                    invalid_when=_string_list(payload.get("invalid_when")),
                    evidence_required=_string_list(payload.get("evidence_required")),
                    recommended_actions=_string_list(payload.get("recommended_actions")),
                    source_refs=_source_references(payload.get("source_refs")),
                    source_snapshot_hash=snapshot.content_hash,
                    confidence=normalized_confidence,
                    confidence_valid=confidence_valid,
                    model_id=str(getattr(self.backend, "model_id", "")),
                    prompt_id=self.prompt_id,
                    prompt_hash=self.prompt_hash,
                    raw_payload=raw_payload,
                )
            )
        return candidates
