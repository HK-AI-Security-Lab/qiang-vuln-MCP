from __future__ import annotations

import sys

import pytest

from code_knowledge.joern import SubprocessDockerJoernRunner
from execution_audit import DurableAuditJournal, read_event_journal, verify_event_journal
from security_agent import LocalServiceToolGateway
from security_agent.model_loop import SecurityAgentRunner, SecurityAgentTask, ToolCall


class _Context:
    run_id = "live-audit"
    index_id = "idx-test"


class _Service:
    tool_names = ("find_symbols",)

    def call_tool(self, name, arguments, context):
        assert name == "find_symbols"
        return {
            "ok": True,
            "result": {
                "evidence": [
                    {
                        "evidence_id": "ev_live_1",
                        "kind": "method",
                        "summary": "found target",
                    }
                ]
            },
        }


class _FailingSecondDecisionBackend:
    def __init__(self, journal_path) -> None:
        self.journal_path = journal_path

    def decide(self, state):
        if not state.steps:
            return ToolCall("find_symbols", {"pattern": "OnRemoteRequest"})
        # The tool/evidence events must already be durable before this run fails.
        assert verify_event_journal(self.journal_path)
        durable_types = [
            event["event_type"] for event in read_event_journal(self.journal_path)
        ]
        assert "evidence.observed" in durable_types
        assert durable_types[-1] == "model.request.started"
        raise RuntimeError("simulated model endpoint outage")


def test_runner_persists_model_mcp_evidence_and_failure_envelopes_before_run_end(
    tmp_path,
) -> None:
    path = tmp_path / "agent-events.jsonl"
    journal = DurableAuditJournal(path, task_id="live-audit", trace_id="fixed")
    runner = SecurityAgentRunner(
        gateway=LocalServiceToolGateway(_Service(), _Context()),
        backend=_FailingSecondDecisionBackend(path),
        audit_journal=journal,
    )

    with pytest.raises(RuntimeError, match="endpoint outage"):
        runner.run(SecurityAgentTask("live-audit", "Inspect the receiver", max_steps=3))

    events = read_event_journal(path)
    event_types = [event["event_type"] for event in events]
    assert event_types == [
        "agent.run.started",
        "model.request.started",
        "model.response.received",
        "agent.decision.accepted",
        "mcp.tool.started",
        "mcp.tool.completed",
        "evidence.observed",
        "model.request.started",
        "model.request.failed",
        "analysis.failure.classified",
        "agent.run.failed",
    ]
    model_event = next(event for event in events if event["event_type"] == "model.response.received")
    assert model_event["execution"]["component"] == "model"
    assert model_event["execution"]["output"]["snapshot"]["type"] == "tool_call"
    tool_event = next(event for event in events if event["event_type"] == "mcp.tool.completed")
    assert tool_event["execution"]["component"] == "mcp_tool"
    assert events[-1]["execution"]["error"]["type"] == "RuntimeError"
    classification = next(
        event for event in events if event["event_type"] == "analysis.failure.classified"
    )
    assert classification["payload"]["category"] == "environment"
    assert classification["payload"]["code"] == "model_endpoint"
    assert verify_event_journal(path)


def test_joern_subprocess_uses_the_same_external_command_envelope(tmp_path) -> None:
    path = tmp_path / "external-events.jsonl"
    journal = DurableAuditJournal(path, task_id="external")
    runner = SubprocessDockerJoernRunner(audit_journal=journal)

    output = runner._run(
        (sys.executable, "-c", "print('observable')"),
        30,
        operation="test.command",
    )

    assert output.strip() == "observable"
    events = read_event_journal(path)
    assert [event["event_type"] for event in events] == [
        "external.command.started",
        "external.command.completed",
    ]
    assert events[-1]["execution"]["component"] == "external_command"
    assert events[-1]["execution"]["output"]["snapshot"]["returncode"] == 0
    assert verify_event_journal(path)
