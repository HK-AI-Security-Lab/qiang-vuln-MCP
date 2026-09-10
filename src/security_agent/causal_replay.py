"""Budgeted asynchronous planning for high-value causal replay experiments."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from typing import Any, Tuple
from uuid import uuid4

from .model_loop import AgentRunResult

CAUSAL_REPLAY_SCHEMA_VERSION = "1.0"
REPLAY_VARIANTS = ("without_document_evidence", "without_code_evidence")


@dataclass(frozen=True)
class CausalReplayPolicy:
    enabled: bool = False
    asynchronous: bool = True
    require_validated_poc: bool = True
    high_value_severities: Tuple[str, ...] = ("critical", "high")
    non_high_value_sample_rate: float = 0.02
    max_replays_per_finding: int = 2
    per_finding_token_budget: int = 20_000
    daily_token_budget: int = 100_000

    def __post_init__(self) -> None:
        if not 0 <= self.non_high_value_sample_rate <= 1:
            raise ValueError("non_high_value_sample_rate must be between 0 and 1")
        if self.max_replays_per_finding not in (1, 2):
            raise ValueError("max_replays_per_finding must be 1 or 2")
        if self.per_finding_token_budget < 1 or self.daily_token_budget < 1:
            raise ValueError("causal replay token budgets must be positive")


@dataclass(frozen=True)
class CausalReplayDecision:
    status: str
    reason: str
    selected_by: str
    variants: Tuple[str, ...] = ()
    token_budget: int = 0
    asynchronous: bool = True
    checkpoint_sequence: int = 0

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": CAUSAL_REPLAY_SCHEMA_VERSION,
            "status": self.status,
            "reason": self.reason,
            "selected_by": self.selected_by,
            "variants": list(self.variants),
            "token_budget": self.token_budget,
            "asynchronous": self.asynchronous,
            "checkpoint_sequence": self.checkpoint_sequence,
        }


class CausalReplayPlanner:
    def __init__(self, policy: CausalReplayPolicy | None = None) -> None:
        self.policy = policy or CausalReplayPolicy()

    @staticmethod
    def _sampled(task_id: str, rate: float) -> bool:
        bucket = int(sha256(task_id.encode("utf-8")).hexdigest()[:8], 16) / 0xFFFFFFFF
        return bucket < rate

    @staticmethod
    def _checkpoint(run: AgentRunResult) -> int:
        for step in run.steps:
            if step.action.receipt.dependent_evidence_ids:
                return step.sequence
        return 0

    def plan(
        self,
        run: AgentRunResult,
        *,
        poc_validated: bool = False,
        severity: str = "unknown",
        tokens_used_today: int = 0,
        estimated_tokens_per_replay: int = 8_000,
    ) -> CausalReplayDecision:
        policy = self.policy
        if not policy.enabled:
            return CausalReplayDecision(
                "skipped_policy", "causal replay is disabled by default", "none"
            )

        high_value = (
            run.conclusion.verdict == "vulnerable"
            and severity.lower() in policy.high_value_severities
            and (poc_validated or not policy.require_validated_poc)
        )
        sampled = not high_value and self._sampled(
            run.task_id, policy.non_high_value_sample_rate
        )
        if not high_value and not sampled:
            return CausalReplayDecision(
                "skipped_policy",
                "finding did not pass the high-value gate or stratified sample",
                "none",
            )

        selected_by = "high_value_poc" if high_value else "stratified_sample"
        variants = REPLAY_VARIANTS[: policy.max_replays_per_finding]
        requested = estimated_tokens_per_replay * len(variants)
        available_daily = max(0, policy.daily_token_budget - tokens_used_today)
        allowed = min(policy.per_finding_token_budget, available_daily)
        if allowed < estimated_tokens_per_replay:
            return CausalReplayDecision(
                "skipped_budget",
                "remaining token budget cannot fund one bounded replay",
                selected_by,
            )
        affordable_count = min(len(variants), allowed // estimated_tokens_per_replay)
        variants = variants[:affordable_count]
        token_budget = min(requested, estimated_tokens_per_replay * affordable_count)
        return CausalReplayDecision(
            status="queued" if policy.asynchronous else "ready",
            reason="selected for bounded counterfactual replay",
            selected_by=selected_by,
            variants=variants,
            token_budget=token_budget,
            asynchronous=policy.asynchronous,
            checkpoint_sequence=self._checkpoint(run),
        )


class CausalReplayQueue:
    """Append-only local queue; a separate worker may consume queued jobs later."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def _jobs(self) -> list[dict[str, Any]]:
        if not self.path.is_file():
            return []
        latest: dict[str, dict[str, Any]] = {}
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if not line:
                continue
            event = json.loads(line)
            if not isinstance(event, dict) or not event.get("job_id"):
                continue
            job_id = str(event["job_id"])
            merged = dict(latest.get(job_id, {}))
            merged.update(event)
            latest[job_id] = merged
        return list(latest.values())

    def append_status(
        self,
        job_id: str,
        status: str,
        *,
        actual_tokens: int = 0,
        error: str = "",
    ) -> dict[str, Any]:
        if status not in ("running", "completed", "failed", "cancelled"):
            raise ValueError("unsupported causal replay job status")
        current = next(
            (job for job in self._jobs() if job.get("job_id") == job_id), None
        )
        if current is None:
            raise KeyError("unknown causal replay job_id")
        event = {
            "schema_version": CAUSAL_REPLAY_SCHEMA_VERSION,
            "event_type": "causal_replay.status",
            "job_id": job_id,
            "job_key": current.get("job_key"),
            "recorded_at": datetime.now(timezone.utc).isoformat(),
            "status": status,
            "actual_tokens": max(0, int(actual_tokens)),
            "error": error[:1000],
        }
        with self.path.open("a", encoding="utf-8", newline="\n") as stream:
            stream.write(json.dumps(event, ensure_ascii=False, sort_keys=True) + "\n")
        return event

    def reserved_tokens_today(self) -> int:
        today = datetime.now(timezone.utc).date().isoformat()
        return sum(
            int(job.get("decision", {}).get("token_budget", 0))
            for job in self._jobs()
            if str(job.get("created_at", "")).startswith(today)
            and job.get("status") in ("queued", "running")
        )

    def enqueue(
        self,
        run: AgentRunResult,
        decision: CausalReplayDecision,
    ) -> dict[str, Any] | None:
        if decision.status != "queued":
            return None
        identity = {
            "task_id": run.task_id,
            "baseline_verdict": run.conclusion.verdict,
            "baseline_evidence_ids": list(run.conclusion.evidence_ids),
            "variants": list(decision.variants),
        }
        job_key = sha256(
            json.dumps(identity, sort_keys=True, separators=(",", ":")).encode("utf-8")
        ).hexdigest()
        if any(
            existing.get("job_key") == job_key
            and existing.get("status") in ("queued", "running")
            for existing in self._jobs()
        ):
            return None
        job = {
            "schema_version": CAUSAL_REPLAY_SCHEMA_VERSION,
            "job_id": uuid4().hex,
            "job_key": job_key,
            "created_at": datetime.now(timezone.utc).isoformat(),
            "status": "queued",
            "task_id": run.task_id,
            "baseline_verdict": run.conclusion.verdict,
            "baseline_evidence_ids": list(run.conclusion.evidence_ids),
            "decision": decision.to_dict(),
        }
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8", newline="\n") as stream:
            stream.write(json.dumps(job, ensure_ascii=False, sort_keys=True) + "\n")
        return job

class CausalReplayScheduler:
    """Combine policy, persisted reservations, deduplication, and queueing."""

    def __init__(self, planner: CausalReplayPlanner, queue: CausalReplayQueue) -> None:
        self.planner = planner
        self.queue = queue

    def schedule(
        self,
        run: AgentRunResult,
        *,
        poc_validated: bool = False,
        severity: str = "unknown",
        consumed_tokens_today: int = 0,
        estimated_tokens_per_replay: int = 8_000,
    ) -> tuple[CausalReplayDecision, dict[str, Any] | None]:
        reserved = self.queue.reserved_tokens_today()
        decision = self.planner.plan(
            run,
            poc_validated=poc_validated,
            severity=severity,
            tokens_used_today=consumed_tokens_today + reserved,
            estimated_tokens_per_replay=estimated_tokens_per_replay,
        )
        return decision, self.queue.enqueue(run, decision)
