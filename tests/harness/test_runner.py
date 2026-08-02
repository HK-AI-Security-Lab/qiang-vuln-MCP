from __future__ import annotations

import json
import os
import subprocess
import sys
import time
from pathlib import Path
from typing import Any

import pytest

from knowledge_mcp.service import CapabilityContext

from harness.contracts import HarnessConfig, RunStatus, Verdict
from harness.mcp_client import HarnessMcpClient
from harness.persistence import CheckpointIntegrityError, CheckpointInterrupted
from harness.runner import HarnessRunner


class ScriptedBackend:
    def __init__(self, outputs: dict[str, Any]) -> None:
        self.outputs = outputs
        self.calls: list[str] = []

    def generate(self, stage: str, message: dict[str, Any], execution: Any) -> Any:
        self.calls.append(stage)
        output = self.outputs[stage]
        agent_output = dict(output(message) if callable(output) else output)
        return _provider_result(
            agent_output,
            execution,
            completion_tokens={"triage": 3, "analyze": 5, "verify": 4}[stage],
        )


class BudgetRecordingBackend:
    def __init__(self, *, analyze_usage: Any = 5) -> None:
        self.analyze_usage = analyze_usage
        self.requests: list[tuple[str, Any]] = []

    def generate(self, stage: str, message: dict[str, Any], execution: Any) -> dict[str, Any]:
        self.requests.append((stage, execution))
        ref = message["stage_evidence_refs"][0]["ref"]
        if stage == "triage":
            return _provider_result({"candidate_ids": [ref]}, execution, completion_tokens=3)
        if stage == "analyze":
            payload = {
                "hypothesis": "untrusted input reaches sink",
                "citations": [ref],
                "applicability": ["untrusted input"],
                "evidence_gaps": [],
                "adopted_refs": [ref],
            }
            if self.analyze_usage == "missing":
                return _provider_result(payload, execution, usage=None)
            requested_cap = (
                execution.max_tokens + 1
                if self.analyze_usage == "mismatched_cap"
                else execution.max_tokens
            )
            completion_tokens = (
                execution.max_tokens + 1
                if self.analyze_usage == "over_cap"
                else -1
                if self.analyze_usage == "negative_usage"
                else self.analyze_usage
            )
            return _provider_result(
                payload,
                execution,
                requested_max_tokens=requested_cap,
                completion_tokens=completion_tokens,
            )
        return _provider_result(
            {
                "decision": "vulnerable",
                "evidence": [{"ref": ref, "claim": "sink receives untrusted input"}],
                "claims": [{"text": "untrusted input reaches sink"}],
            },
            execution,
            completion_tokens=4,
        )


def _provider_result(
    agent_output: dict[str, Any],
    execution: Any,
    *,
    requested_max_tokens: int | None = None,
    completion_tokens: int = 0,
    usage: Any = ...,
) -> Any:
    from harness.contracts import ProviderExecutionResult, ProviderUsage

    provider_usage = (
        ProviderUsage(
            requested_max_tokens=(
                execution.max_tokens if requested_max_tokens is None else requested_max_tokens
            ),
            completion_tokens=completion_tokens,
            provider_response_hash="scripted-response",
            provider_metadata={"adapter": "scripted"},
        )
        if usage is ...
        else usage
    )
    return ProviderExecutionResult(agent_output=agent_output, usage=provider_usage)


class FakeMcpServer:
    def __init__(self, *, error_code: str | None = None) -> None:
        self.error_code = error_code
        self.calls: list[tuple[str, dict[str, Any], CapabilityContext]] = []

    def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        context: CapabilityContext,
    ) -> dict[str, Any]:
        self.calls.append((tool_name, dict(arguments), context))
        if self.error_code is not None:
            return {
                "request_id": "request-1",
                "schema_version": "1.0",
                "snapshot_hash": "snapshot",
                "error": {"code": self.error_code, "message": "denied by test policy"},
            }
        if tool_name == "read_source_file":
            result: dict[str, Any] = {
                "content": "void entry() { sink(input); }",
                "provenance": {"path": "entry.cpp"},
            }
        elif tool_name == "read_function":
            result = {"entity": {"entity_id": "entry", "source": "sink(input);"}}
        elif tool_name == "search_knowledge":
            result = {
                "cards": [
                    {
                        "card_id": "card-1",
                        "statement": "entry requires validation",
                        "source_refs": [{"block_id": "b1"}],
                    }
                ]
            }
        else:
            result = {
                "cards": [{"card_id": "card-1", "source_refs": [{"block_id": "b1"}]}],
                "functions": [{"entity_id": "entry"}],
                "provenance": {"snapshot_hash": "snapshot"},
            }
        return {
            "request_id": "request-1",
            "schema_version": "1.0",
            "snapshot_hash": "snapshot",
            "run_snapshot_hash": "run-snapshot",
            "result": result,
        }


class SleepingMcpServer(FakeMcpServer):
    def __init__(self, delay_seconds: float) -> None:
        super().__init__()
        self.delay_seconds = delay_seconds

    def call_tool(
        self,
        tool_name: str,
        arguments: dict[str, Any],
        context: CapabilityContext,
    ) -> dict[str, Any]:
        self.calls.append((tool_name, dict(arguments), context))
        time.sleep(self.delay_seconds)
        return {
            "request_id": "slow-request",
            "schema_version": "1.0",
            "snapshot_hash": "snapshot",
            "run_snapshot_hash": "run-snapshot",
            "result": {
                "content": "void entry() { sink(input); }",
                "provenance": {"path": "entry.cpp"},
            },
        }


def test_mcp_client_emits_stable_card_id_and_source_references() -> None:
    context = CapabilityContext("evidence-run", "C2", "agent")
    client = HarnessMcpClient.bind(FakeMcpServer(), context)

    response = client.call("search_knowledge", {"query": "validation"})
    evidence = client.pending_evidence()
    record = client.drain_records()[0]

    assert "result" in response
    assert [(item.kind, item.ref) for item in evidence] == [
        ("knowledge", "knowledge:snapshot:card-1"),
        ("knowledge_source", "source:snapshot:b1"),
    ]
    assert [item.ref for item in record.retrieved] == ["knowledge:snapshot:card-1"]
    assert [item.ref for item in record.exposed] == ["knowledge:snapshot:card-1"]


def test_mcp_client_separates_ranked_candidates_from_gated_exposure() -> None:
    def call_tool(*_: Any) -> dict[str, Any]:
        return {
            "request_id": "request-ranked",
            "schema_version": "1.0",
            "snapshot_hash": "snapshot",
            "run_snapshot_hash": "run-snapshot",
            "result": {
                "gated_decisions": [
                    {"rank": 1, "card_id": "z-rank-1", "included": False},
                    {"rank": 2, "card_id": "a-rank-2", "included": True},
                ],
                "cards": [
                    {
                        "card_id": "a-rank-2",
                        "statement": "included card",
                        "source_refs": [{"block_id": "included-source"}],
                    }
                ],
            },
        }

    client = HarnessMcpClient(call_tool, CapabilityContext("ranked-run", "C4"))

    client.call(
        "retrieve_for_state",
        {"routing_mode": "gated", "state": {"focus": "validation"}},
    )
    evidence = client.pending_evidence()
    record = client.drain_records()[0]

    assert [item.ref for item in record.retrieved] == [
        "knowledge:snapshot:z-rank-1",
        "knowledge:snapshot:a-rank-2",
    ]
    assert [item.ref for item in record.exposed] == [
        "knowledge:snapshot:a-rank-2"
    ]
    assert [item.ref for item in evidence] == [
        "knowledge:snapshot:a-rank-2",
        "source:snapshot:included-source",
    ]


def _config(
    condition_id: str = "C4",
    *,
    tool_budget: int = 8,
    token_budget: int = 100,
    time_budget_seconds: float = 30,
) -> HarnessConfig:
    return HarnessConfig(
        condition_id=condition_id,
        model_id="scripted-model",
        prompt_hash="prompt-hash",
        harness_hash="harness-hash",
        source_snapshot_hash="source-hash",
        knowledge_snapshot_hash="knowledge-hash",
        tool_budget=tool_budget,
        token_budget=token_budget,
        time_budget_seconds=time_budget_seconds,
    )


def _backend() -> ScriptedBackend:
    def triage(message: dict[str, Any]) -> dict[str, Any]:
        return {
            "candidate_ids": [message["stage_evidence_refs"][0]["ref"]],
        }

    def analyze(message: dict[str, Any]) -> dict[str, Any]:
        ref = message["stage_evidence_refs"][0]["ref"]
        return {
            "hypothesis": "untrusted input reaches sink",
            "citations": [ref],
            "applicability": ["untrusted input"],
            "evidence_gaps": [],
            "adopted_refs": [ref],
        }

    def verify(message: dict[str, Any]) -> dict[str, Any]:
        ref = message["stage_evidence_refs"][0]["ref"]
        return {
            "decision": "vulnerable",
            "evidence": [{"ref": ref, "claim": "sink receives untrusted input"}],
            "claims": [{"text": "untrusted input reaches sink"}],
        }

    return ScriptedBackend(
        {
            "triage": triage,
            "analyze": analyze,
            "verify": verify,
        }
    )


def _task() -> dict[str, Any]:
    return {
        "focus": "untrusted input sink",
        "facts": ["untrusted input"],
        "source_path": "entry.cpp",
        "entity_id": "entry",
    }


def _runner(
    tmp_path: Path,
    *,
    condition_id: str = "C4",
    tool_budget: int = 8,
    token_budget: int = 100,
    time_budget_seconds: float = 30,
    server: FakeMcpServer | None = None,
    backend: ScriptedBackend | None = None,
    executor: Any = None,
    checkpoint_failure_hook: Any = None,
    clock: Any = None,
) -> tuple[HarnessRunner, FakeMcpServer, ScriptedBackend]:
    fake_server = server or FakeMcpServer()
    scripted = backend or _backend()
    context = CapabilityContext("run-1", condition_id, "agent")
    client = HarnessMcpClient(fake_server.call_tool, context)
    runner_options = {}
    if executor is not None:
        runner_options["executor"] = executor
    if clock is not None:
        runner_options["clock"] = clock
    return (
        HarnessRunner(
            config=_config(
                condition_id,
                tool_budget=tool_budget,
                token_budget=token_budget,
                time_budget_seconds=time_budget_seconds,
            ),
            client=client,
            backend=scripted,
            checkpoint_root=tmp_path,
            checkpoint_failure_hook=checkpoint_failure_hook,
            **runner_options,
        ),
        fake_server,
        scripted,
    )


@pytest.mark.parametrize(
    ("condition_id", "expected_tools"),
    [
        ("C0", {"read_source_file"}),
        ("C1", {"read_source_file", "read_function", "get_call_graph"}),
        ("C2", {"read_source_file", "search_knowledge"}),
        ("C3", {"read_source_file", "retrieve_for_state"}),
        ("C4", {"read_source_file", "retrieve_for_state"}),
    ],
)
def test_harness_runs_each_condition_through_mcp_only(
    tmp_path: Path, condition_id: str, expected_tools: set[str]
) -> None:
    runner, server, backend = _runner(tmp_path, condition_id=condition_id)

    result = runner.run(run_id="run-1", task=_task())

    assert result.status is RunStatus.SUCCEEDED
    assert result.verdict is Verdict.VULNERABLE
    assert backend.calls == ["triage", "analyze", "verify"]
    assert server.calls
    assert {call[0] for call in server.calls} == expected_tools
    if condition_id in {"C3", "C4"}:
        modes = {
            call[1]["routing_mode"]
            for call in server.calls
            if call[0] == "retrieve_for_state"
        }
        assert modes == ({"ungated"} if condition_id == "C3" else {"gated"})
    trace_text = result.trace_path.read_text(encoding="utf-8")
    assert "ground_truth" not in trace_text
    assert "expected_code_evidence" not in trace_text


def test_resume_is_idempotent_and_checkpoint_trace_are_integrity_bound(tmp_path: Path) -> None:
    first_runner, first_server, _ = _runner(tmp_path)
    first = first_runner.run(run_id="run-1", task=_task())
    call_count = len(first_server.calls)

    second_runner, second_server, second_backend = _runner(tmp_path)
    resumed = second_runner.resume(run_id="run-1", task=_task())

    assert resumed == first
    assert len(first_server.calls) == call_count
    assert second_server.calls == []
    assert second_backend.calls == []
    checkpoint = tmp_path / "run-1" / "checkpoint.json"
    payload = json.loads(checkpoint.read_text(encoding="utf-8"))
    payload["trace_sha256"] = "tampered"
    checkpoint.write_text(json.dumps(payload), encoding="utf-8")

    with pytest.raises(CheckpointIntegrityError):
        second_runner.resume(run_id="run-1", task=_task())


def test_resume_completes_interrupted_report_without_replaying_agents_or_tools(tmp_path: Path) -> None:
    interrupted = False

    def interrupt_after_report_checkpoint(point: str) -> None:
        nonlocal interrupted
        checkpoint = tmp_path / "run-1" / "checkpoint.json"
        if point != "after_checkpoint_replace" or interrupted or not checkpoint.exists():
            return
        document = json.loads(checkpoint.read_text(encoding="utf-8"))
        if (
            document["state"]["phase"] == "REPORT"
            and document["state"]["run_status"] == "running"
            and not any(event["step_id"] == "report.final" for event in document["trace"]["events"])
        ):
            interrupted = True
            raise RuntimeError("interrupted after VERIFY to REPORT")

    first_runner, first_server, _ = _runner(
        tmp_path, checkpoint_failure_hook=interrupt_after_report_checkpoint
    )
    with pytest.raises(CheckpointInterrupted, match="VERIFY to REPORT"):
        first_runner.run(run_id="run-1", task=_task())
    original_calls = list(first_server.calls)

    resumed_runner, resumed_server, resumed_backend = _runner(tmp_path)
    result = resumed_runner.resume(run_id="run-1", task=_task())
    events = [
        json.loads(line)
        for line in result.trace_path.read_text(encoding="utf-8").splitlines()
        if line
    ]

    assert interrupted is True
    assert result.status is RunStatus.SUCCEEDED
    assert result.verdict is Verdict.VULNERABLE
    assert resumed_server.calls == []
    assert resumed_backend.calls == []
    assert first_server.calls == original_calls
    assert [event["step_id"] for event in events].count("report.final") == 1
    assert len({event["step_id"] for event in events}) == len(events)


def test_tool_budget_exhaustion_stops_evidence_collection_and_forces_inconclusive(
    tmp_path: Path,
) -> None:
    runner, server, backend = _runner(tmp_path, tool_budget=0)

    result = runner.run(run_id="run-1", task=_task())

    assert result.status is RunStatus.SUCCEEDED
    assert result.verdict is Verdict.INCONCLUSIVE
    assert server.calls == []
    assert backend.calls == []
    assert any(error["code"] == "budget_exceeded" for error in result.errors)
    assert "budget_exceeded" in result.trace_path.read_text(encoding="utf-8")


def test_policy_denied_is_recorded_without_worker_fallback(tmp_path: Path) -> None:
    runner, server, _ = _runner(tmp_path, server=FakeMcpServer(error_code="policy_denied"))

    result = runner.run(run_id="run-1", task=_task())

    assert result.verdict is Verdict.INCONCLUSIVE
    assert len(server.calls) == 1
    assert server.calls[0][0] == "read_source_file"
    assert any(error["code"] == "policy_denied" for error in result.errors)


@pytest.mark.parametrize(
    ("token_budget", "time_budget_seconds", "expected_error"),
    [
        (0, 30, "token_budget_exhausted"),
        (100, 0, "time_budget_exhausted"),
    ],
)
def test_token_or_time_budget_stops_workers_before_any_evidence_call(
    tmp_path: Path,
    token_budget: int,
    time_budget_seconds: int,
    expected_error: str,
) -> None:
    server = FakeMcpServer()
    backend = _backend()
    context = CapabilityContext("run-1", "C4", "agent")
    runner = HarnessRunner(
        config=HarnessConfig(
            condition_id="C4",
            model_id="scripted-model",
            prompt_hash="prompt-hash",
            harness_hash="harness-hash",
            source_snapshot_hash="source-hash",
            knowledge_snapshot_hash="knowledge-hash",
            tool_budget=8,
            token_budget=token_budget,
            time_budget_seconds=time_budget_seconds,
        ),
        client=HarnessMcpClient(server.call_tool, context),
        backend=backend,
        checkpoint_root=tmp_path,
    )

    result = runner.run(run_id="run-1", task=_task())

    assert result.status is RunStatus.SUCCEEDED
    assert result.verdict is Verdict.INCONCLUSIVE
    assert server.calls == []
    assert backend.calls == []
    assert any(error["code"] == expected_error for error in result.errors)


def test_executor_timeout_prevents_later_mcp_or_llm_calls_and_traces_unknown_outcome(
    tmp_path: Path,
) -> None:
    executor_calls: list[tuple[str, float]] = []

    def timeout_executor(operation: Any, timeout_seconds: float, operation_name: str) -> Any:
        executor_calls.append((operation_name, timeout_seconds))
        raise TimeoutError("test deadline")

    runner, server, backend = _runner(
        tmp_path,
        executor=timeout_executor,
        time_budget_seconds=5,
        clock=lambda: 0.0,
    )

    result = runner.run(run_id="run-1", task=_task())

    assert result.status is RunStatus.SUCCEEDED
    assert result.verdict is Verdict.INCONCLUSIVE
    assert executor_calls == [("mcp.read_source_file", 5)]
    assert server.calls == []
    assert backend.calls == []
    assert any(error["code"] == "time_budget_exhausted" for error in result.errors)
    assert "completion outcome is unknown" in result.trace_path.read_text(encoding="utf-8")


def test_default_executor_returns_before_slow_mcp_call_completes_without_later_calls(
    tmp_path: Path,
) -> None:
    delay_seconds = 0.75
    server = SleepingMcpServer(delay_seconds)
    backend = _backend()
    runner, _, _ = _runner(
        tmp_path,
        condition_id="C0",
        server=server,
        backend=backend,
        time_budget_seconds=0.05,
    )

    started = time.monotonic()
    result = runner.run(run_id="run-1", task=_task())
    elapsed = time.monotonic() - started

    assert elapsed < 0.35
    assert result.verdict is Verdict.INCONCLUSIVE
    assert backend.calls == []
    assert [call[0] for call in server.calls] == ["read_source_file"]
    assert "completion outcome is unknown" in result.trace_path.read_text(encoding="utf-8")


def test_timeout_boundary_does_not_hold_a_spawned_python_process_open(tmp_path: Path) -> None:
    source_root = Path(__file__).resolve().parents[2] / "src"
    environment = dict(os.environ)
    environment["PYTHONPATH"] = str(source_root) + os.pathsep + environment.get("PYTHONPATH", "")
    script = "\n".join(
        [
            "import time",
            "from harness.runner import HarnessRunner",
            "try:",
            "    HarnessRunner._timeout_aware_executor(lambda: time.sleep(1.5), 0.05, 'sleep')",
            "except TimeoutError:",
            "    pass",
        ]
    )

    try:
        completed = subprocess.run(
            [sys.executable, "-c", script],
            cwd=tmp_path,
            env=environment,
            capture_output=True,
            text=True,
            timeout=0.8,
            check=False,
        )
    except subprocess.TimeoutExpired:
        pytest.fail("timed-out executor kept the spawned Python process alive")

    assert completed.returncode == 0, completed.stderr


def test_analyzer_and_verifier_receive_decreasing_remaining_token_caps(tmp_path: Path) -> None:
    backend = BudgetRecordingBackend()
    runner, _, _ = _runner(tmp_path, backend=backend, token_budget=20)

    result = runner.run(run_id="run-1", task=_task())
    requests = {stage: execution for stage, execution in backend.requests}

    assert result.verdict is Verdict.VULNERABLE
    assert requests["analyze"].max_tokens == 17
    assert requests["verify"].max_tokens == 12
    assert 0 < requests["verify"].max_tokens < requests["analyze"].max_tokens
    assert requests["analyze"].time_budget_seconds > 0


def test_provider_may_request_a_smaller_per_completion_token_cap(tmp_path: Path) -> None:
    class CappedBackend:
        def generate(self, stage: str, message: dict[str, Any], execution: Any) -> Any:
            ref = message["stage_evidence_refs"][0]["ref"]
            if stage == "triage":
                payload = {"candidate_ids": [ref]}
            elif stage == "analyze":
                payload = {
                    "hypothesis": "untrusted input reaches sink",
                    "citations": [ref],
                    "applicability": ["untrusted input"],
                    "evidence_gaps": [],
                    "adopted_refs": [ref],
                }
            else:
                payload = {
                    "decision": "vulnerable",
                    "evidence": [{"ref": ref, "claim": "sink receives untrusted input"}],
                    "claims": [{"text": "untrusted input reaches sink"}],
                }
            return _provider_result(
                payload,
                execution,
                requested_max_tokens=min(4, execution.max_tokens),
                completion_tokens=1,
            )

    runner, _, _ = _runner(tmp_path, backend=CappedBackend(), token_budget=20)

    result = runner.run(run_id="run-1", task=_task())

    assert result.verdict is Verdict.VULNERABLE
    assert not result.errors


@pytest.mark.parametrize(
    ("analyze_usage", "expected_error"),
    [
        ("missing", "provider_usage_invalid"),
        ("mismatched_cap", "provider_usage_invalid"),
        ("negative_usage", "token_budget_invalid"),
        ("over_cap", "token_budget_exhausted"),
    ],
)
def test_missing_or_over_cap_provider_usage_forces_inconclusive(
    tmp_path: Path, analyze_usage: str, expected_error: str
) -> None:
    backend = BudgetRecordingBackend(analyze_usage=analyze_usage)
    runner, _, _ = _runner(tmp_path, backend=backend, token_budget=10)

    result = runner.run(run_id="run-1", task=_task())

    assert result.status is RunStatus.SUCCEEDED
    assert result.verdict is Verdict.INCONCLUSIVE
    assert any(error["code"] == expected_error for error in result.errors)


def test_agent_payload_tokens_used_is_rejected_and_cannot_control_accounting(tmp_path: Path) -> None:
    class PayloadTokenBackend(BudgetRecordingBackend):
        def generate(self, stage: str, message: dict[str, Any], execution: Any) -> Any:
            result = super().generate(stage, message, execution)
            if stage == "triage":
                return _provider_result(
                    {**result.agent_output, "tokens_used": 0},
                    execution,
                    completion_tokens=3,
                )
            return result

    runner, _, _ = _runner(tmp_path, backend=PayloadTokenBackend(), token_budget=10)

    result = runner.run(run_id="run-1", task=_task())

    assert result.status is RunStatus.FAILED
    assert result.verdict is Verdict.INCONCLUSIVE
    assert any(error["code"] == "agent_output_rejected" for error in result.errors)


def test_missing_required_evidence_forces_inconclusive(tmp_path: Path) -> None:
    backend = _backend()
    backend.outputs["verify"] = {
        "decision": "vulnerable",
        "evidence": [],
        "claims": [],
    }
    runner, _, _ = _runner(tmp_path, backend=backend)

    result = runner.run(run_id="run-1", task=_task())

    assert result.status is RunStatus.SUCCEEDED
    assert result.verdict is Verdict.INCONCLUSIVE
    assert any(error["code"] == "required_evidence_missing" for error in result.errors)


@pytest.mark.parametrize(
    "forbidden_output",
    [
        {"candidate_ids": ["entry"], "verdict": "vulnerable"},
        {"candidate_ids": ["entry"], "expected_code_evidence": ["entry"]},
    ],
)
def test_worker_output_cannot_supply_verdict_or_expected_evidence_labels(
    tmp_path: Path, forbidden_output: dict[str, Any]
) -> None:
    backend = _backend()
    backend.outputs["triage"] = forbidden_output
    runner, server, _ = _runner(tmp_path, backend=backend)

    result = runner.run(run_id="run-1", task=_task())

    assert result.status is RunStatus.FAILED
    assert result.verdict is Verdict.INCONCLUSIVE
    assert backend.calls == ["triage"]
    assert [call[0] for call in server.calls] == ["read_source_file", "retrieve_for_state"]
    assert any(error["code"] == "agent_output_rejected" for error in result.errors)


def test_resume_fails_closed_when_pinned_config_hash_changes(tmp_path: Path) -> None:
    first_runner, _, _ = _runner(tmp_path)
    first_runner.run(run_id="run-1", task=_task())
    server = FakeMcpServer()
    context = CapabilityContext("run-1", "C4", "agent")
    changed = HarnessConfig(
        condition_id="C4",
        model_id="scripted-model",
        prompt_hash="prompt-hash",
        harness_hash="harness-hash",
        source_snapshot_hash="different-source-snapshot",
        knowledge_snapshot_hash="knowledge-hash",
        tool_budget=8,
        token_budget=100,
        time_budget_seconds=30,
    )
    runner = HarnessRunner(
        config=changed,
        client=HarnessMcpClient(server.call_tool, context),
        backend=_backend(),
        checkpoint_root=tmp_path,
    )

    with pytest.raises(CheckpointIntegrityError):
        runner.resume(run_id="run-1", task=_task())
