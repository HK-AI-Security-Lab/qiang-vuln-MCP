from __future__ import annotations

from typing import Mapping

import pytest

from dig_mcp_gateway import (
    RecoveryAdvisedToolGatewayError,
    RecoveryAwareToolGateway,
    ToolDefinition,
    ToolGatewayError,
)
from execution_audit import (
    DurableAuditJournal,
    FailureFingerprint,
    RunbookLifecyclePolicy,
    RunbookRegistry,
    read_event_journal,
)


class _FailingGateway:
    def __init__(self) -> None:
        self.calls = 0
        self.closed = False

    @property
    def gateway_name(self) -> str:
        return "sandbox"

    def list_tools(self):
        return (ToolDefinition("apply_patch"),)

    def call_tool(self, name: str, arguments: Mapping[str, object]):
        self.calls += 1
        raise ToolGatewayError("CreateProcessWithLogonW failed: 1385")

    def metadata(self, tool_name=None):
        return {"service": "sandbox", "transport": "fake"}

    def close(self) -> None:
        self.closed = True


def _active_1385_registry(path) -> tuple[RunbookRegistry, str]:
    registry = RunbookRegistry(
        path,
        policy=RunbookLifecyclePolicy(
            min_occurrences_to_verify=1,
            min_distinct_traces_to_verify=1,
            min_recovery_attempts_to_verify=1,
            min_recovery_success_rate=1.0,
        ),
    )
    fingerprint = FailureFingerprint.create(
        component="sandbox",
        operation="apply_patch",
        message="CreateProcessWithLogonW failed: 1385",
        category="environment",
        error_type="ToolGatewayError",
        retryable=False,
    )
    record = registry.observe_fingerprint(
        fingerprint, source_event_id="e1", trace_id="t1"
    )
    registry.update_draft(
        record.runbook_id,
        title="Windows sandbox error 1385",
        recommended_actions=("Use a controlled exact replacement.",),
        forbidden_actions=("Do not repeat the same failed launch.",),
        actor="human:test",
        reason="Reviewed deterministic fallback.",
    )
    registry.record_recovery(
        record.runbook_id, success=True, trace_id="t1"
    )
    registry.transition(
        record.runbook_id,
        "active",
        actor="ci:test",
        reason="Smoke passed.",
    )
    return registry, record.runbook_id


def test_active_runbook_advises_and_suppresses_second_nonretryable_call(tmp_path) -> None:
    registry, runbook_id = _active_1385_registry(tmp_path / "runbooks.jsonl")
    child = _FailingGateway()
    audit_path = tmp_path / "lookup.jsonl"
    gateway = RecoveryAwareToolGateway(
        child,
        registry=registry,
        audit_journal=DurableAuditJournal(audit_path, task_id="test"),
        close_child=True,
    )

    with pytest.raises(RecoveryAdvisedToolGatewayError) as first:
        gateway.call_tool("apply_patch", {"path": "one.py"})
    with pytest.raises(RecoveryAdvisedToolGatewayError) as second:
        gateway.call_tool("apply_patch", {"path": "one.py"})

    assert first.value.recovery_hint["runbook_id"] == runbook_id
    assert first.value.recovery_hint["retry_suppressed"] is False
    assert second.value.recovery_hint["retry_suppressed"] is True
    assert child.calls == 1
    events = read_event_journal(audit_path)
    assert [event["event_type"] for event in events] == [
        "operational_memory.lookup",
        "operational_memory.lookup",
    ]

    gateway.close()
    assert child.closed


def test_different_request_is_not_suppressed(tmp_path) -> None:
    registry, _ = _active_1385_registry(tmp_path / "runbooks.jsonl")
    child = _FailingGateway()
    gateway = RecoveryAwareToolGateway(child, registry=registry)

    with pytest.raises(RecoveryAdvisedToolGatewayError):
        gateway.call_tool("apply_patch", {"path": "one.py"})
    with pytest.raises(RecoveryAdvisedToolGatewayError):
        gateway.call_tool("apply_patch", {"path": "two.py"})

    assert child.calls == 2
