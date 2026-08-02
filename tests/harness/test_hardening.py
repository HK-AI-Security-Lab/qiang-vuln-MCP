from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

import harness.persistence as persistence
from knowledge_mcp.service import CapabilityContext

from harness.contracts import (
    AgentState,
    HarnessConfig,
    HarnessResult,
    Phase,
    ProcessTrace,
    ProviderExecutionResult,
    ProviderUsage,
    RunStatus,
    TraceEvent,
    Verdict,
)
from harness.mcp_client import HarnessMcpClient
from harness.persistence import CheckpointIntegrityError, CheckpointStore
from harness.runner import HarnessRunner
from harness.sanitize import TraceSanitizationError


class ProvenanceServer:
    def __init__(self) -> None:
        self.calls: list[str] = []

    def call_tool(self, tool_name: str, _: dict[str, Any], __: CapabilityContext) -> dict[str, Any]:
        self.calls.append(tool_name)
        return {
            "request_id": "request",
            "schema_version": "1.0",
            "snapshot_hash": "source-snapshot",
            "run_snapshot_hash": "run-snapshot",
            "result": {
                "content": "void entry() { sink(input); }",
                "provenance": {"path": "entry.cpp", "snapshot_hash": "source-snapshot"},
            },
        }


class ForgedCitationBackend:
    def __init__(self, *, forged_evidence: bool = False) -> None:
        self.forged_evidence = forged_evidence

    def generate(self, stage: str, _: dict[str, Any], execution: Any) -> Any:
        if stage == "triage":
            output = {"candidate_ids": ["source:source-snapshot:entry.cpp"]}
        elif stage == "analyze":
            output = {
                "hypothesis": "input reaches sink",
                "citations": [
                    "source:source-snapshot:entry.cpp"
                    if self.forged_evidence
                    else "forged-reference"
                ],
                "applicability": [],
                "evidence_gaps": [],
                "adopted_refs": [],
            }
        else:
            output = {
                "decision": "vulnerable",
                "evidence": [
                    {
                        "ref": (
                            "forged-reference"
                            if self.forged_evidence
                            else "source:source-snapshot:entry.cpp"
                        ),
                        "claim": "untrusted input reaches sink",
                    }
                ],
                "claims": [{"text": "input reaches sink"}],
            }
        return _provider_result(output, execution)


class LedgerBackend:
    def generate(self, stage: str, message: dict[str, Any], execution: Any) -> Any:
        ref = message["stage_evidence_refs"][0]["ref"]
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
                "claims": [{"text": "source reaches sink"}],
            }
        return _provider_result(output, execution)


def _provider_result(output: dict[str, Any], execution: Any) -> ProviderExecutionResult:
    return ProviderExecutionResult(
        agent_output=output,
        usage=ProviderUsage(
            requested_max_tokens=execution.max_tokens,
            completion_tokens=1,
            provider_response_hash="hardening-response",
        ),
    )


def _config() -> HarnessConfig:
    return HarnessConfig(
        condition_id="C0",
        model_id="scripted",
        prompt_hash="prompt",
        harness_hash="harness",
        source_snapshot_hash="source-snapshot",
        knowledge_snapshot_hash="knowledge-snapshot",
        tool_budget=10,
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


@pytest.mark.parametrize("forged_evidence", [False, True])
def test_forged_citation_or_evidence_reference_forces_inconclusive(
    tmp_path: Path, forged_evidence: bool
) -> None:
    server = ProvenanceServer()
    context = CapabilityContext("run-1", "C0", "agent")
    runner = HarnessRunner(
        config=_config(),
        client=HarnessMcpClient(server.call_tool, context),
        backend=ForgedCitationBackend(forged_evidence=forged_evidence),
        checkpoint_root=tmp_path,
    )

    result = runner.run(run_id="run-1", task=_task())

    assert result.status is RunStatus.SUCCEEDED
    assert result.verdict is Verdict.INCONCLUSIVE
    assert any(error["code"] == "evidence_provenance_rejected" for error in result.errors)
    assert result.trace_path.read_text(encoding="utf-8").count('"event_id"') == len(
        {event["event_id"] for event in _jsonl(result.trace_path)}
    )


@pytest.mark.parametrize(
    "payload",
    [
        {"tool": {"nested": {"gold keywords": "leak"}}},
        {"errors": [{"message": "contains ground truth marker"}]},
        {"claims": [{"text": "expected-code-evidence: hidden"}]},
        {"evidence": [{"ref": "x", "claim": "Gold Verdict vulnerable"}]},
        {"tool": {"nested": {"expected_knowledge_ids": ["controller-only"]}}},
        {"tool": {"nested": {"knowledge_applicable_because": ["controller-only"]}}},
        {"tool": {"nested": {"invalid_when_evidence": ["controller-only"]}}},
        {"tool": {"nested": {"expected_static_facts": ["controller-only"]}}},
        {"tool": {"nested": {"expected.code.evidence": ["controller-only"]}}},
        {"tool": {"nested": {"expected.knowledge.ids": ["controller-only"]}}},
        {"tool": {"nested": {"knowledge.applicable.because": ["controller-only"]}}},
        {"tool": {"nested": {"invalid.when.evidence": ["controller-only"]}}},
        {"tool": {"nested": {"expected.static.facts": ["controller-only"]}}},
    ],
)
def test_trace_sanitizer_rejects_nested_marker_variants(payload: dict[str, Any]) -> None:
    kwargs = {
        "event_id": "event-1",
        "step_id": "step-1",
        "event_type": "agent",
        "phase": Phase.TRIAGE,
        "run_id": "run-1",
        "task_id": "case-1",
        "condition_id": "C0",
        "model_id": "model",
        "prompt_hash": "prompt",
        "harness_hash": "harness",
        "config_hash": "config",
        "source_snapshot_hash": "source",
        "knowledge_snapshot_hash": "knowledge",
    }
    kwargs.update(payload)

    with pytest.raises(TraceSanitizationError):
        TraceEvent(**kwargs)


def test_checkpoint_recovers_complete_event_batch_after_projection_interruption(
    tmp_path: Path,
) -> None:
    state = AgentState.create(run_id="run-1", task_id="case-1", config=_config(), task_hash="task-hash")
    trace = ProcessTrace.create(run_id="run-1", task_id="case-1", config=_config())
    trace.append(
        TraceEvent(
            event_id="tool.triage.read_source_file",
            step_id="tool.triage.read_source_file",
            event_type="tool",
            phase=Phase.TRIAGE,
            run_id="run-1",
            task_id="case-1",
            condition_id="C0",
            model_id="scripted",
            prompt_hash="prompt",
            harness_hash="harness",
            config_hash=_config().content_hash(),
            source_snapshot_hash="source-snapshot",
            knowledge_snapshot_hash="knowledge-snapshot",
            tool={"name": "read_source_file", "snapshot_hash": "source-snapshot"},
        )
    )

    def interrupt(point: str) -> None:
        if point == "after_checkpoint_replace":
            raise RuntimeError("simulated interruption")

    interrupted = CheckpointStore(tmp_path, failure_hook=interrupt)
    with pytest.raises(RuntimeError, match="simulated interruption"):
        interrupted.commit(state, trace)

    recovered_state, recovered_trace = CheckpointStore(tmp_path).load(
        run_id="run-1",
        config=_config(),
        task_hash="task-hash",
    )

    assert recovered_state == state
    assert [event.event_id for event in recovered_trace.events] == ["tool.triage.read_source_file"]
    assert [event["event_id"] for event in _jsonl(tmp_path / "run-1" / "trace.jsonl")] == [
        "tool.triage.read_source_file"
    ]


def test_atomic_write_retries_transient_windows_replace_denial(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    target = tmp_path / "checkpoint.json"
    original_replace = persistence.os.replace
    calls = 0

    def temporarily_locked(source: Any, destination: Any) -> None:
        nonlocal calls
        calls += 1
        if calls == 1:
            raise PermissionError(5, "Access is denied")
        original_replace(source, destination)

    monkeypatch.setattr(persistence.os, "replace", temporarily_locked)

    CheckpointStore._atomic_write(target, '{"ok":true}\n')

    assert calls == 2
    assert target.read_text(encoding="utf-8") == '{"ok":true}\n'


def test_checkpoint_rejects_unknown_schema_even_when_trace_projection_is_present(tmp_path: Path) -> None:
    store = CheckpointStore(tmp_path)
    state = AgentState.create(run_id="run-1", task_id="case-1", config=_config(), task_hash="task-hash")
    trace = ProcessTrace.create(run_id="run-1", task_id="case-1", config=_config())
    store.commit(state, trace)
    checkpoint = tmp_path / "run-1" / "checkpoint.json"
    document = __import__("json").loads(checkpoint.read_text(encoding="utf-8"))
    document["schema_version"] = "99.0"
    checkpoint.write_text(__import__("json").dumps(document), encoding="utf-8")

    with pytest.raises(CheckpointIntegrityError):
        store.load(run_id="run-1", config=_config(), task_hash="task-hash")


def test_checkpoint_rejects_state_hash_tampering_before_resume(tmp_path: Path) -> None:
    store = CheckpointStore(tmp_path)
    state = AgentState.create(run_id="run-1", task_id="case-1", config=_config(), task_hash="task-hash")
    trace = ProcessTrace.create(run_id="run-1", task_id="case-1", config=_config())
    store.commit(state, trace)
    checkpoint = tmp_path / "run-1" / "checkpoint.json"
    document = __import__("json").loads(checkpoint.read_text(encoding="utf-8"))
    document["state"]["evidence_ledger"] = [
        {
            "ref": "entity:source-snapshot:forged",
            "kind": "entity",
            "snapshot_hash": "source-snapshot",
            "schema_version": "1.0",
        }
    ]
    checkpoint.write_text(__import__("json").dumps(document), encoding="utf-8")

    with pytest.raises(CheckpointIntegrityError):
        store.load(run_id="run-1", config=_config(), task_hash="task-hash")


def test_checkpoint_recovers_when_interrupted_after_jsonl_projection(tmp_path: Path) -> None:
    state = AgentState.create(run_id="run-1", task_id="case-1", config=_config(), task_hash="task-hash")
    trace = ProcessTrace.create(run_id="run-1", task_id="case-1", config=_config())

    def interrupt(point: str) -> None:
        if point == "after_trace_projection":
            raise RuntimeError("simulated post-projection interruption")

    with pytest.raises(RuntimeError, match="post-projection"):
        CheckpointStore(tmp_path, failure_hook=interrupt).commit(state, trace)

    recovered_state, recovered_trace = CheckpointStore(tmp_path).load(
        run_id="run-1",
        config=_config(),
        task_hash="task-hash",
    )
    assert recovered_state == state
    assert recovered_trace.events == []


def test_runner_resume_dedupes_mid_stage_checkpoint_batch_after_projection_crash(
    tmp_path: Path,
) -> None:
    server = ProvenanceServer()
    context = CapabilityContext("run-1", "C0", "agent")
    checkpoints = 0

    def interrupt(point: str) -> None:
        nonlocal checkpoints
        if point == "after_checkpoint_replace":
            checkpoints += 1
            if checkpoints == 6:
                raise RuntimeError("crash after triage checkpoint")

    first = HarnessRunner(
        config=_config(),
        client=HarnessMcpClient(server.call_tool, context),
        backend=LedgerBackend(),
        checkpoint_root=tmp_path,
        checkpoint_failure_hook=interrupt,
    )
    with pytest.raises(RuntimeError, match="crash after triage checkpoint"):
        first.run(run_id="run-1", task=_task())
    assert server.calls == ["read_source_file"]

    resumed = HarnessRunner(
        config=_config(),
        client=HarnessMcpClient(server.call_tool, context),
        backend=LedgerBackend(),
        checkpoint_root=tmp_path,
    ).resume(run_id="run-1", task=_task())

    assert resumed.verdict is Verdict.VULNERABLE
    assert server.calls == ["read_source_file", "read_source_file", "read_source_file"]
    ids = [event["event_id"] for event in _jsonl(resumed.trace_path)]
    assert len(ids) == len(set(ids))
    assert [
        event["tool"]["name"]
        for event in _jsonl(resumed.trace_path)
        if event["event_type"] == "tool" and event["phase"] == "TRIAGE"
    ] == ["read_source_file"]


def test_harness_result_round_trips_and_rejects_unknown_schema(tmp_path: Path) -> None:
    result = HarnessResult(
        run_id="run-1",
        task_id="case-1",
        status=RunStatus.SUCCEEDED,
        verdict=Verdict.INCONCLUSIVE,
        trace_path=tmp_path / "trace.jsonl",
        checkpoint_path=tmp_path / "checkpoint.json",
        errors=({"code": "budget_exceeded", "message": "tool budget exhausted"},),
    )

    serialized = result.to_dict()

    assert HarnessResult.from_dict(serialized) == result
    serialized["schema_version"] = "99.0"
    with pytest.raises(ValueError):
        HarnessResult.from_dict(serialized)


def _jsonl(path: Path) -> list[dict[str, Any]]:
    import json

    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line]
