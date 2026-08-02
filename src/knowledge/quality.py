"""Deterministic quality gates for untrusted candidate knowledge cards."""

from __future__ import annotations

from hashlib import sha256
import math
from typing import Iterable, List, Sequence, Set

from .contracts import (
    CandidateKnowledgeCard,
    CanonicalKnowledgeCard,
    QualityRecord,
    QualityReport,
    SourceReference,
    StructuralBlock,
)


def _normalized(value: str) -> str:
    return " ".join(value.lower().split())


def _set(values: Iterable[str]) -> Set[str]:
    return {_normalized(value) for value in values if _normalized(value)}


class QualityGate:
    """Publish only grounded, actionable cards; retain all rejected provenance."""

    @staticmethod
    def _validation_reasons(
        candidate: CandidateKnowledgeCard,
        blocks: Sequence[StructuralBlock],
    ) -> List[str]:
        reasons: List[str] = []
        if not candidate.statement:
            reasons.append("statement")
        if not candidate.knowledge_type:
            reasons.append("knowledge_type")
        if not candidate.source_refs:
            reasons.append("source_refs")
        if not candidate.evidence_required:
            reasons.append("evidence_required")
        if not candidate.recommended_actions:
            reasons.append("recommended_actions")
        if (
            not candidate.confidence_valid
            or not math.isfinite(candidate.confidence)
            or not 0.0 <= candidate.confidence <= 1.0
        ):
            reasons.append("confidence")

        source_pairs = {
            (block.snapshot_hash, block.block_id)
            for block in blocks
        }
        for reference in candidate.source_refs:
            if reference.snapshot_hash != candidate.source_snapshot_hash:
                reasons.append("source_snapshot_mismatch")
                break
            if (reference.snapshot_hash, reference.block_id) not in source_pairs:
                reasons.append("invalid_source_ref")
                break
        return reasons

    @staticmethod
    def _conflict(
        left: CandidateKnowledgeCard,
        right: CandidateKnowledgeCard,
    ) -> bool:
        return bool(
            _set(left.applicability) & _set(right.invalid_when)
            or _set(right.applicability) & _set(left.invalid_when)
        )

    @staticmethod
    def _self_conflict(candidate: CandidateKnowledgeCard) -> bool:
        return bool(_set(candidate.applicability) & _set(candidate.invalid_when))

    @staticmethod
    def _canonical(candidate: CandidateKnowledgeCard) -> CanonicalKnowledgeCard:
        seen: Set[tuple] = set()
        source_refs: List[SourceReference] = []
        for reference in candidate.source_refs:
            identity = (reference.snapshot_hash, reference.block_id)
            if identity not in seen:
                seen.add(identity)
                source_refs.append(reference)
        identity = "{}\0{}\0{}".format(
            _normalized(candidate.statement),
            candidate.knowledge_type,
            "\0".join("{}:{}".format(ref.snapshot_hash, ref.block_id) for ref in source_refs),
        )
        return CanonicalKnowledgeCard(
            card_id=sha256(identity.encode("utf-8")).hexdigest()[:24],
            statement=candidate.statement,
            knowledge_type=candidate.knowledge_type,
            applicability=candidate.applicability,
            invalid_when=candidate.invalid_when,
            evidence_required=candidate.evidence_required,
            recommended_actions=candidate.recommended_actions,
            source_refs=source_refs,
            confidence=candidate.confidence,
            model_id=candidate.model_id,
            prompt_id=candidate.prompt_id,
            prompt_hash=candidate.prompt_hash,
        )

    def evaluate(
        self,
        candidates: Sequence[CandidateKnowledgeCard],
        blocks: Sequence[StructuralBlock],
    ) -> QualityReport:
        report = QualityReport()
        valid_by_statement: dict = {}
        for candidate in candidates:
            reasons = self._validation_reasons(candidate, blocks)
            if reasons:
                report.rejected.append(
                    QualityRecord(
                        candidate=candidate,
                        reasons=reasons,
                        quality_status="rejected",
                    )
                )
                continue
            if self._self_conflict(candidate):
                report.quarantine.append(
                    QualityRecord(
                        candidate=candidate,
                        reasons=["conflicting applicability"],
                        quality_status="quarantine",
                    )
                )
                continue
            valid_by_statement.setdefault(_normalized(candidate.statement), []).append(candidate)

        for grouped_candidates in valid_by_statement.values():
            is_conflicting = any(
                self._conflict(left, right)
                for index, left in enumerate(grouped_candidates)
                for right in grouped_candidates[index + 1 :]
            )
            if is_conflicting:
                for candidate in grouped_candidates:
                    report.quarantine.append(
                        QualityRecord(
                            candidate=candidate,
                            reasons=["conflicting applicability"],
                            quality_status="quarantine",
                        )
                    )
                continue

            primary = grouped_candidates[0]
            report.accepted.append(self._canonical(primary))
            for duplicate in grouped_candidates[1:]:
                report.rejected.append(
                    QualityRecord(
                        candidate=duplicate,
                        reasons=["duplicate"],
                        quality_status="rejected",
                    )
                )
        return report
