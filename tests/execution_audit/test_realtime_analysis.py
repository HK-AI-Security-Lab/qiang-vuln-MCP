from __future__ import annotations

from datetime import datetime, timezone

import pytest

from execution_audit import (
    DurableAuditJournal,
    ExecutionEnvelope,
    classify_failure_event,
    read_event_journal,
    render_failure_summary_markdown,
    summarize_event_journals,
    verify_event_journal,
)


def _envelope(
    *,
    component: str,
    operation: str,
    status: str,
    input_value=None,
    output_value=None,
    error=None,
    metadata=None,
) -> ExecutionEnvelope:
    started_at = datetime.now(timezone.utc).isoformat()
    return ExecutionEnvelope.create(
        component=component,
        operation=operation,
        status=status,
        input_value={} if input_value is None else input_value,
        output_value=output_value,
        error=error,
        started_at=started_at,
        ended_at=started_at if status != "started" else "",
        duration_ms=1.0 if status != "started" else None,
        metadata=metadata,
    )


def _failed_event(component: str, message: str, *, code: str = "") -> dict:
    output = {"error": {"code": code, "message": message}} if code else None
    return {
        "event_id": "event-{}-{}".format(component, code or "failure"),
        "event_type": "{}.failed".format(
            "model.request"
            if component == "model"
            else "mcp.tool"
            if component == "mcp_tool"
            else "agent.run"
        ),
        "execution": {
            "component": component,
            "status": "error",
            "execution_id": "exec-test",
            "metadata": {"service": "test-service"},
            "error": {"type": "TestError", "message": message},
            "output": {"snapshot": output},
        },
    }


@pytest.mark.parametrize(
    ("event", "category", "failure_code"),
    [
        (_failed_event("model", "AgentProtocolError: invalid tool call schema"), "model", "model_protocol"),
        (_failed_event("model", "API connection timeout"), "environment", "model_endpoint"),
        (_failed_event("mcp_tool", "provider returned an internal error"), "component", "mcp_component"),
        (
            _failed_event("mcp_tool", "pattern is required", code="invalid_input"),
            "input_data",
            "invalid_tool_input",
        ),
        (_failed_event("agent", "unexpected failure"), "unknown", "unclassified_failure"),
    ],
)
def test_failure_classifier_uses_small_explainable_categories(
    event, category, failure_code
) -> None:
    attribution = classify_failure_event(event)

    assert attribution is not None
    assert attribution.category == category
    assert attribution.code == failure_code
    assert attribution.rule_id.endswith(".v1")
    assert attribution.source_event_ids == (event["event_id"],)


def test_realtime_analyzer_appends_repeated_zero_and_environment_findings(tmp_path) -> None:
    path = tmp_path / "realtime.jsonl"
    journal = DurableAuditJournal(path, task_id="realtime", trace_id="trace")
    tool_input = {"name": "find_symbols", "arguments": {"pattern": "Missing"}}
    empty_output = {"ok": True, "result": {"evidence": []}}

    for _ in range(2):
        journal.append(
            "mcp.tool.completed",
            {"tool": "find_symbols", "ok": True},
            envelope=_envelope(
                component="mcp_tool",
                operation="find_symbols",
                status="ok",
                input_value=tool_input,
                output_value=empty_output,
                metadata={"service": "SecurityCodeMcpService"},
            ),
        )
    journal.append(
        "external.command.failed",
        {"operation": "poc.compile"},
        envelope=_envelope(
            component="external_command",
            operation="poc.compile",
            status="error",
            input_value={"argv": ["hdc", "shell", "build"]},
            error=RuntimeError("HDC toolchain could not connect to virtual machine"),
            metadata={"tool": "hdc"},
        ),
    )

    events = read_event_journal(path)
    signals = [
        event["payload"]
        for event in events
        if event["event_type"] == "analysis.signal.detected"
    ]
    failures = [
        event["payload"]
        for event in events
        if event["event_type"] == "analysis.failure.classified"
    ]
    assert {signal["signal_type"] for signal in signals} == {
        "repeated_query",
        "consecutive_zero_evidence",
    }
    assert next(
        signal for signal in signals if signal["signal_type"] == "repeated_query"
    )["details"]["reason"] == "same_zero_result"
    assert failures[0]["category"] == "environment"
    assert failures[0]["component"] == "hdc"
    assert failures[0]["code"] == "external_environment"
    assert verify_event_journal(path)

    summary = summarize_event_journals([path, tmp_path / "missing.jsonl"])
    assert summary["journal_count"] == 2
    assert summary["valid_journal_count"] == 1
    assert summary["invalid_journal_count"] == 1
    assert summary["failure_count"] == 1
    assert summary["failures_by_category"] == {"environment": 1}
    assert summary["signals_by_type"] == {
        "consecutive_zero_evidence": 1,
        "repeated_query": 1,
    }
    markdown = render_failure_summary_markdown(summary)
    assert "`environment`" in markdown
    assert "`repeated_query`" in markdown
