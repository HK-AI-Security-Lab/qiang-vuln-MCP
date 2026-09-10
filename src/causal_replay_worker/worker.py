"""Single-consumer JSONL worker for budgeted causal replay jobs."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Mapping

from .contracts import (
    REPLAY_RESULT_SCHEMA_VERSION,
    ReplayBackend,
    ReplayVariantRequest,
    ReplayVariantResult,
)


@dataclass(frozen=True)
class ReplayWorkerResult:
    job_id: str
    task_id: str
    status: str
    actual_tokens: int
    variants: tuple[ReplayVariantResult, ...] = ()
    error: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": REPLAY_RESULT_SCHEMA_VERSION,
            "job_id": self.job_id,
            "task_id": self.task_id,
            "status": self.status,
            "actual_tokens": self.actual_tokens,
            "variants": [value.to_dict() for value in self.variants],
            "error": self.error,
        }


class ReplayJsonlStore:
    """Read and append events compatible with ``CausalReplayQueue`` JSONL."""

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def jobs(self) -> list[dict[str, Any]]:
        if not self.path.is_file():
            return []
        latest: dict[str, dict[str, Any]] = {}
        for line in self.path.read_text(encoding="utf-8").splitlines():
            if not line.strip():
                continue
            event = json.loads(line)
            if not isinstance(event, Mapping) or not event.get("job_id"):
                continue
            job_id = str(event["job_id"])
            merged = dict(latest.get(job_id, {}))
            merged.update(event)
            latest[job_id] = merged
        return sorted(
            latest.values(),
            key=lambda value: (str(value.get("created_at", "")), str(value.get("job_id", ""))),
        )

    def queued(self) -> list[dict[str, Any]]:
        return [job for job in self.jobs() if job.get("status") == "queued"]

    def append(self, event: Mapping[str, Any]) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        with self.path.open("a", encoding="utf-8", newline="\n") as stream:
            stream.write(json.dumps(dict(event), ensure_ascii=False, sort_keys=True) + "\n")

    def claim(self, job_id: str) -> dict[str, Any] | None:
        """Claim a queued job. Run only one worker process per queue file."""

        job = next((value for value in self.jobs() if value.get("job_id") == job_id), None)
        if job is None or job.get("status") != "queued":
            return None
        self.append(
            {
                "schema_version": REPLAY_RESULT_SCHEMA_VERSION,
                "event_type": "causal_replay.status",
                "job_id": job_id,
                "job_key": job.get("job_key", ""),
                "recorded_at": datetime.now(timezone.utc).isoformat(),
                "status": "running",
                "actual_tokens": 0,
                "error": "",
            }
        )
        claimed = dict(job)
        claimed["status"] = "running"
        return claimed

    def finish(self, job: Mapping[str, Any], result: ReplayWorkerResult) -> None:
        event = {
            "schema_version": REPLAY_RESULT_SCHEMA_VERSION,
            "event_type": "causal_replay.result",
            "job_id": result.job_id,
            "job_key": job.get("job_key", ""),
            "recorded_at": datetime.now(timezone.utc).isoformat(),
            "status": result.status,
            "actual_tokens": result.actual_tokens,
            "error": result.error[:1000],
        }
        if result.variants:
            baseline_verdict = str(job.get("baseline_verdict", ""))
            baseline_ids = {str(value) for value in job.get("baseline_evidence_ids", ())}
            event["result"] = {
                "variants": [value.to_dict() for value in result.variants],
                "causal_comparison": [
                    {
                        "variant": value.variant,
                        "verdict_changed": value.verdict != baseline_verdict,
                        "cited_evidence_changed": set(value.evidence_ids) != baseline_ids,
                    }
                    for value in result.variants
                ],
            }
        self.append(event)


class CausalReplayWorker:
    """Consume selected jobs and delegate each bounded variant to a backend."""

    def __init__(self, *, store: ReplayJsonlStore, backend: ReplayBackend) -> None:
        self.store = store
        self.backend = backend

    def process_next(self) -> ReplayWorkerResult | None:
        queued = self.store.queued()
        if not queued:
            return None
        job = self.store.claim(str(queued[0]["job_id"]))
        if job is None:
            return None
        job_id = str(job["job_id"])
        task_id = str(job.get("task_id", ""))
        used = 0
        completed: list[ReplayVariantResult] = []
        try:
            decision = job.get("decision", {})
            if not isinstance(decision, Mapping):
                raise ValueError("replay job decision must be an object")
            variants = tuple(str(value) for value in decision.get("variants", ()) if str(value))
            total_budget = int(decision.get("token_budget", 0))
            if not variants or total_budget < len(variants):
                raise ValueError("replay job has no executable variants or token budget")
            checkpoint = int(decision.get("checkpoint_sequence", 0))
            for index, variant in enumerate(variants):
                remaining_variants = len(variants) - index
                variant_budget = (total_budget - used) // remaining_variants
                request = ReplayVariantRequest(
                    job_id=job_id,
                    task_id=task_id,
                    variant=variant,
                    token_budget=variant_budget,
                    checkpoint_sequence=checkpoint,
                    baseline_verdict=str(job.get("baseline_verdict", "")),
                    baseline_evidence_ids=tuple(
                        str(value) for value in job.get("baseline_evidence_ids", ())
                    ),
                    job=job,
                )
                outcome = self.backend.replay(request)
                if outcome.variant != variant:
                    raise ValueError("replay backend returned the wrong variant")
                if outcome.actual_tokens > variant_budget:
                    raise ValueError("replay backend exceeded its variant token budget")
                used += outcome.actual_tokens
                completed.append(outcome)
            result = ReplayWorkerResult(
                job_id=job_id,
                task_id=task_id,
                status="completed",
                actual_tokens=used,
                variants=tuple(completed),
            )
        except Exception as exc:
            result = ReplayWorkerResult(
                job_id=job_id,
                task_id=task_id,
                status="failed",
                actual_tokens=used,
                variants=tuple(completed),
                error=str(exc)[:1000],
            )
        self.store.finish(job, result)
        return result

    def run(self, *, max_jobs: int | None = None) -> list[ReplayWorkerResult]:
        results: list[ReplayWorkerResult] = []
        while max_jobs is None or len(results) < max_jobs:
            result = self.process_next()
            if result is None:
                break
            results.append(result)
        return results

