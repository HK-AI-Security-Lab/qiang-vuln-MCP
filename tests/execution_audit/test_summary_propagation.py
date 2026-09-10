from __future__ import annotations

from datetime import datetime, timezone

from execution_audit import DurableAuditJournal, ExecutionEnvelope, summarize_event_journals


def _failed_envelope(component: str, operation: str, message: str) -> ExecutionEnvelope:
    timestamp = datetime.now(timezone.utc).isoformat()
    return ExecutionEnvelope.create(
        component=component,
        operation=operation,
        status="error",
        input_value={},
        output_value=None,
        error=RuntimeError(message),
        started_at=timestamp,
        ended_at=timestamp,
        duration_ms=1.0,
    )


def test_offline_summary_does_not_count_propagated_agent_failure_twice(tmp_path) -> None:
    path = tmp_path / "propagated.jsonl"
    journal = DurableAuditJournal(path, task_id="propagated", trace_id="trace")
    journal.append("agent.run.started", {"task_id": "propagated"})
    journal.append(
        "model.request.failed",
        {"sequence": 0},
        envelope=_failed_envelope("model", "decide", "API connection timeout"),
    )
    journal.append(
        "agent.run.failed",
        {"completed_steps": 0},
        envelope=_failed_envelope(
            "agent", "security_investigation", "API connection timeout"
        ),
    )

    summary = summarize_event_journals([path])

    assert summary["failed_run_count"] == 1
    assert summary["failure_count"] == 1
    assert summary["failures_by_category"] == {"environment": 1}
