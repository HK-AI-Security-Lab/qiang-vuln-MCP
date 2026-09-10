from __future__ import annotations

import json

from causal_replay_worker import (
    CausalReplayWorker,
    DeterministicReplayBackend,
    ReplayJsonlStore,
    ReplayVariantResult,
)


def _queued_job() -> dict[str, object]:
    return {
        "schema_version": "1.0",
        "job_id": "job-1",
        "job_key": "deduplicated-key",
        "created_at": "2026-08-03T00:00:00+00:00",
        "status": "queued",
        "task_id": "finding-1",
        "baseline_verdict": "vulnerable",
        "baseline_evidence_ids": ["doc_ev_1", "code_ev_1"],
        "decision": {
            "variants": ["without_document_evidence", "without_code_evidence"],
            "token_budget": 1000,
            "checkpoint_sequence": 2,
        },
    }


def test_worker_consumes_job_and_writes_causal_result(tmp_path) -> None:
    path = tmp_path / "replay.jsonl"
    path.write_text(json.dumps(_queued_job()) + "\n", encoding="utf-8")
    store = ReplayJsonlStore(path)

    result = CausalReplayWorker(
        store=store, backend=DeterministicReplayBackend()
    ).process_next()

    assert result is not None and result.status == "completed"
    assert result.actual_tokens == 128
    latest = store.jobs()[0]
    assert latest["status"] == "completed"
    assert latest["result"]["causal_comparison"] == [
        {
            "variant": "without_document_evidence",
            "verdict_changed": False,
            "cited_evidence_changed": True,
        },
        {
            "variant": "without_code_evidence",
            "verdict_changed": True,
            "cited_evidence_changed": True,
        },
    ]
    assert CausalReplayWorker(
        store=store, backend=DeterministicReplayBackend()
    ).process_next() is None


class _OverspendingBackend:
    def replay(self, request):
        return ReplayVariantResult(
            variant=request.variant,
            verdict="inconclusive",
            actual_tokens=request.token_budget + 1,
        )


def test_worker_fails_closed_when_backend_exceeds_budget(tmp_path) -> None:
    path = tmp_path / "replay.jsonl"
    path.write_text(json.dumps(_queued_job()) + "\n", encoding="utf-8")
    result = CausalReplayWorker(
        store=ReplayJsonlStore(path), backend=_OverspendingBackend()
    ).process_next()

    assert result is not None and result.status == "failed"
    assert "exceeded" in result.error

