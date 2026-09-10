"""Stable contracts for asynchronous causal replay execution."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Protocol, Tuple, runtime_checkable


REPLAY_RESULT_SCHEMA_VERSION = "1.0"


@dataclass(frozen=True)
class ReplayVariantRequest:
    """One bounded counterfactual requested by a queued replay job."""

    job_id: str
    task_id: str
    variant: str
    token_budget: int
    checkpoint_sequence: int
    baseline_verdict: str
    baseline_evidence_ids: Tuple[str, ...]
    job: Mapping[str, Any]

    def __post_init__(self) -> None:
        if not self.job_id or not self.task_id or not self.variant:
            raise ValueError("replay request requires job_id, task_id, and variant")
        if self.token_budget < 1:
            raise ValueError("replay request token_budget must be positive")


@dataclass(frozen=True)
class ReplayVariantResult:
    """Small, provider-neutral result returned by a replay backend."""

    variant: str
    verdict: str
    evidence_ids: Tuple[str, ...] = ()
    tool_names: Tuple[str, ...] = ()
    actual_tokens: int = 0
    summary: str = ""

    def __post_init__(self) -> None:
        if not self.variant or not self.verdict:
            raise ValueError("replay result requires variant and verdict")
        if self.actual_tokens < 0:
            raise ValueError("actual_tokens cannot be negative")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": REPLAY_RESULT_SCHEMA_VERSION,
            "variant": self.variant,
            "verdict": self.verdict,
            "evidence_ids": list(self.evidence_ids),
            "tool_names": list(self.tool_names),
            "actual_tokens": self.actual_tokens,
            "summary": self.summary[:2000],
        }


@runtime_checkable
class ReplayBackend(Protocol):
    """Adapter boundary for a real model-driven or deterministic replay."""

    def replay(self, request: ReplayVariantRequest) -> ReplayVariantResult:
        """Execute exactly one variant within ``request.token_budget``."""

