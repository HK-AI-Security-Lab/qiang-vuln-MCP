from __future__ import annotations

import json
from pathlib import Path
from typing import Any

import pytest

from knowledge_mcp.service import CapabilityContext

from harness.contracts import (
    HarnessConfig,
    Phase,
    ProviderExecutionResult,
    ProviderUsage,
    Verdict,
)
from harness.mcp_client import HarnessMcpClient
from harness.runner import HarnessRunner


class EnvelopeServer:
    def __init__(self, response: Any) -> None:
        self.response = response
        self.calls = 0

    def call_tool(self, *_: Any) -> Any:
        self.calls += 1
        return self.response


class WorkflowServer:
    def __init__(self) -> None:
        self.calls: list[str] = []

    def call_tool(
        self, tool_name: str, arguments: dict[str, Any], _: CapabilityContext
    ) -> dict[str, Any]:
        self.calls.append(tool_name)
        if tool_name == "read_source_file":
            result: dict[str, Any] = {
                "content": "void entry() { sink(input); }",
                "provenance": {"path": "entry.cpp", "snapshot_hash": "run-snapshot"},
            }
        elif tool_name == "read_function":
            result = {"entity": {"entity_id": "entry", "source": "sink(input);"}}
        elif tool_name == "get_call_graph":
            result = {"nodes": [{"entity_id": "entry"}], "edges": []}
        elif tool_name == "search_knowledge":
            result = {
                "cards": [
                    {
                        "card_id": "card",
                        "source_refs": [{"snapshot_hash": "wiki-snapshot", "block_id": "block"}],
                    }
                ]
            }
        else:
            result = {
                "functions": [{"entity_id": "entry"}],
                "cards": [
                    {
                        "card_id": "card",
                        "source_refs": [{"snapshot_hash": "wiki-snapshot", "block_id": "block"}],
                    }
                ],
            }
        return {
            "request_id": "request-{}".format(len(self.calls)),
            "schema_version": "1.0",
            "snapshot_hash": "tool-snapshot",
            "run_snapshot_hash": "run-snapshot",
            "result": result,
        }


class StageEvidenceBackend:
    def generate(self, stage: str, message: dict[str, Any], execution: Any) -> Any:
        refs = message["stage_evidence_refs"]
        assert refs
        ref = refs[-1]["ref"]
        if stage == "triage":
            output = {"candidate_ids": [ref]}
        elif stage == "analyze":
            output = {
                "hypothesis": "input reaches sink",
                "citations": [ref],
                "applicability": [],
                "evidence_gaps": [],
                "adopted_refs": [ref],
            }
        else:
            output = {
                "decision": "vulnerable",
                "evidence": [{"ref": ref, "claim": "input reaches sink"}],
                "claims": [{"text": "source evidence reaches sink"}],
            }
        return ProviderExecutionResult(
            agent_output=output,
            usage=ProviderUsage(
                requested_max_tokens=execution.max_tokens,
                completion_tokens=1,
                provider_response_hash="protocol-response",
            ),
        )


class RaisingBackend:
    def generate(self, _: str, __: dict[str, Any], ___: Any) -> dict[str, Any]:
        raise RuntimeError("backend crashed after MCP inspection")


def _config(condition_id: str = "C4") -> HarnessConfig:
    return HarnessConfig(
        condition_id=condition_id,
        model_id="scripted",
        prompt_hash="prompt",
        harness_hash="harness",
        source_snapshot_hash="source-snapshot",
        knowledge_snapshot_hash="knowledge-snapshot",
        mcp_snapshot_hash="run-snapshot",
        tool_budget=20,
        token_budget=100,
        time_budget_seconds=30,
    )


def _task() -> dict[str, Any]:
    return {
        "task_id": "case-1",
        "focus": "untrusted input",
        "facts": ["untrusted input"],
        "source_path": "entry.cpp",
        "entity_id": "entry",
    }


@pytest.mark.parametrize(
    "envelope",
    [
        ["not", "a", "mapping"],
        {"request_id": "request", "schema_version": "2.0", "snapshot_hash": "run-snapshot", "result": {}},
        {
            "request_id": "request",
            "schema_version": "1.0",
            "snapshot_hash": "run-snapshot",
            "result": {},
            "error": {"code": "policy_denied", "message": "no"},
        },
        {"request_id": "request", "schema_version": "1.0", "snapshot_hash": "", "result": {}},
        {"request_id": "request", "schema_version": "1.0", "snapshot_hash": "tool-snapshot", "result": {}},
    ],
)
def test_client_rejects_malformed_or_unknown_mcp_envelopes(envelope: Any) -> None:
    client = HarnessMcpClient(EnvelopeServer(envelope).call_tool, CapabilityContext("run-1", "C0"))

    result = client.call("read_source_file", {"path": "entry.cpp"})

    assert result["error"]["code"] == "mcp_envelope_invalid"


def test_snapshot_change_after_first_validated_envelope_forces_inconclusive(tmp_path: Path) -> None:
    server = WorkflowServer()
    responses = iter(["run-snapshot", "different-snapshot"])
    original = server.call_tool

    def changed_snapshot(*args: Any) -> dict[str, Any]:
        response = original(*args)
        response["run_snapshot_hash"] = next(responses)
        return response

    runner = HarnessRunner(
        config=_config("C0"),
        client=HarnessMcpClient(changed_snapshot, CapabilityContext("run-1", "C0")),
        backend=StageEvidenceBackend(),
        checkpoint_root=tmp_path,
    )

    result = runner.run(run_id="run-1", task=_task())

    assert result.verdict is Verdict.INCONCLUSIVE
    assert any(error["code"] == "snapshot_mismatch" for error in result.errors)


def test_analyzer_and_verifier_issue_phase_scoped_mcp_calls_with_own_evidence(
    tmp_path: Path,
) -> None:
    server = WorkflowServer()
    runner = HarnessRunner(
        config=_config("C4"),
        client=HarnessMcpClient(server.call_tool, CapabilityContext("run-1", "C4")),
        backend=StageEvidenceBackend(),
        checkpoint_root=tmp_path,
    )

    result = runner.run(run_id="run-1", task=_task())

    assert result.verdict is Verdict.VULNERABLE
    events = _jsonl(result.trace_path)
    by_phase = {
        phase: [event for event in events if event["event_type"] == "tool" and event["phase"] == phase]
        for phase in ("TRIAGE", "ANALYZE", "VERIFY")
    }
    assert {event["tool"]["name"] for event in by_phase["TRIAGE"]} == {
        "read_source_file",
        "retrieve_for_state",
    }
    assert {event["tool"]["name"] for event in by_phase["ANALYZE"]} == {
        "read_source_file",
        "retrieve_for_state",
    }
    assert {event["tool"]["name"] for event in by_phase["VERIFY"]} == {
        "read_source_file",
        "retrieve_for_state",
    }
    analyze_event = next(event for event in events if event["step_id"] == "agent.analyze")
    verify_event = next(event for event in events if event["step_id"] == "agent.verify")
    analyze_refs = {
        ref["ref"]
        for event in by_phase["ANALYZE"]
        for ref in event["tool"]["evidence_refs"]
    }
    verify_refs = {
        ref["ref"]
        for event in by_phase["VERIFY"]
        for ref in event["tool"]["evidence_refs"]
    }
    assert set(analyze_event["hypotheses"][0]["citations"]).issubset(analyze_refs)
    assert {item["ref"] for item in verify_event["evidence"]}.issubset(verify_refs)


def test_remote_call_interruption_keeps_intent_and_never_reissues_operation(tmp_path: Path) -> None:
    server = WorkflowServer()

    def interrupt(point: str) -> None:
        if point == "after_remote_call_before_result":
            raise RuntimeError("simulated remote interruption")

    with pytest.raises(RuntimeError, match="remote interruption"):
        HarnessRunner(
            config=_config("C0"),
            client=HarnessMcpClient(
                server.call_tool,
                CapabilityContext("run-1", "C0"),
                failure_hook=interrupt,
            ),
            backend=StageEvidenceBackend(),
            checkpoint_root=tmp_path,
        ).run(run_id="run-1", task=_task())
    assert server.calls == ["read_source_file"]

    resumed = HarnessRunner(
        config=_config("C0"),
        client=HarnessMcpClient(server.call_tool, CapabilityContext("run-1", "C0")),
        backend=StageEvidenceBackend(),
        checkpoint_root=tmp_path,
    ).resume(run_id="run-1", task=_task())

    assert resumed.verdict is Verdict.INCONCLUSIVE
    assert server.calls == ["read_source_file"]
    assert any(error["code"] == "operation_interrupted" for error in resumed.errors)
    checkpoint = json.loads(resumed.checkpoint_path.read_text(encoding="utf-8"))
    assert checkpoint["state"]["budget"]["tool_calls"] == 1


def test_worker_exception_after_mcp_call_persists_tool_record(tmp_path: Path) -> None:
    server = WorkflowServer()
    result = HarnessRunner(
        config=_config("C0"),
        client=HarnessMcpClient(server.call_tool, CapabilityContext("run-1", "C0")),
        backend=RaisingBackend(),
        checkpoint_root=tmp_path,
    ).run(run_id="run-1", task=_task())

    assert server.calls == ["read_source_file"]
    assert any(error["code"] == "agent_failure" for error in result.errors)
    tool_events = [event for event in _jsonl(result.trace_path) if event["event_type"] == "tool"]
    assert [(event["phase"], event["tool"]["name"]) for event in tool_events] == [
        ("TRIAGE", "read_source_file")
    ]


def _jsonl(path: Path) -> list[dict[str, Any]]:
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]
