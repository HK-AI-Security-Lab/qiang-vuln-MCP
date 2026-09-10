from __future__ import annotations

import json

import pytest

from code_knowledge.security_contracts import SecurityConclusion
from security_agent import (
    AgentProtocolError,
    CausalReplayPlanner,
    CausalReplayPolicy,
    CausalReplayQueue,
    DecisionReceipt,
    DecisionReceiptError,
    build_decision_trace,
)
from security_agent.model_loop import AgentRunResult
from security_agent.openai_backend import OpenAIResponsesSecurityBackend


def _run(verdict: str = "vulnerable") -> AgentRunResult:
    return AgentRunResult(
        task_id="finding-001",
        conclusion=SecurityConclusion(
            verdict=verdict,
            rationale="Evidence-backed test finding.",
            evidence_ids=("evidence-1",),
        ),
        steps=(),
    )


def test_receipt_enforces_enum_length_and_turn_semantics() -> None:
    with pytest.raises(DecisionReceiptError):
        DecisionReceipt(
            schema_version="1.0",
            intent="free_form_intent",
            intent_detail="x",
            expected_signal="y",
            previous_observation_effect="initial",
        )
    with pytest.raises(DecisionReceiptError):
        DecisionReceipt.from_mapping(
            {
                "schema_version": "1.0",
                "intent": "inspect_symbol",
                "intent_detail": "x" * 161,
                "expected_signal": "A bounded result.",
                "previous_observation_effect": "initial",
                "dependent_evidence_ids": [],
            },
            is_initial=True,
        )


def test_audit_enforced_rejects_invalid_receipt_and_best_effort_marks_it() -> None:
    enforced = OpenAIResponsesSecurityBackend(
        tool_names=("find_symbols",), client=object()
    )
    with pytest.raises(AgentProtocolError):
        enforced._tool_call(
            "find_symbols", {"pattern": "entry"}, is_initial=True
        )

    best_effort = OpenAIResponsesSecurityBackend(
        tool_names=("find_symbols",),
        client=object(),
        receipt_mode="best_effort",
    )
    call = best_effort._tool_call(
        "find_symbols", {"pattern": "entry"}, is_initial=True
    )
    assert call.arguments == {"pattern": "entry"}
    assert not call.receipt.valid
    assert "missing decision receipt fields" in call.receipt.validation_error


def test_causal_replay_is_default_off_and_high_value_runs_are_async_and_budgeted(
    tmp_path,
) -> None:
    assert CausalReplayPlanner().plan(_run()).status == "skipped_policy"

    planner = CausalReplayPlanner(
        CausalReplayPolicy(
            enabled=True,
            non_high_value_sample_rate=0,
            per_finding_token_budget=12_000,
            daily_token_budget=50_000,
        )
    )
    decision = planner.plan(
        _run(),
        poc_validated=True,
        severity="critical",
        estimated_tokens_per_replay=8_000,
    )

    assert decision.status == "queued"
    assert decision.selected_by == "high_value_poc"
    assert decision.variants == ("without_document_evidence",)
    assert decision.token_budget == 8_000

    queue_path = tmp_path / "causal-replay.jsonl"
    job = CausalReplayQueue(queue_path).enqueue(_run(), decision)
    assert job is not None and job["status"] == "queued"
    assert json.loads(queue_path.read_text(encoding="utf-8"))["job_id"] == job["job_id"]
    queue = CausalReplayQueue(queue_path)
    assert queue.reserved_tokens_today() == 8_000
    assert queue.enqueue(_run(), decision) is None
    queue.append_status(job["job_id"], "completed", actual_tokens=7_500)
    assert queue.reserved_tokens_today() == 0
    assert queue.enqueue(_run(), decision) is not None
    trace = build_decision_trace(_run(), causal_replay=decision.to_dict())
    assert trace["evidence_contribution"]["causal_contribution"]["status"] == "queued"


def test_causal_replay_samples_non_high_value_and_honors_daily_budget() -> None:
    sampling = CausalReplayPlanner(
        CausalReplayPolicy(enabled=True, non_high_value_sample_rate=1)
    ).plan(_run("protected"), estimated_tokens_per_replay=5_000)
    assert sampling.status == "queued"
    assert sampling.selected_by == "stratified_sample"

    no_budget = CausalReplayPlanner(
        CausalReplayPolicy(enabled=True, daily_token_budget=10_000)
    ).plan(
        _run(),
        poc_validated=True,
        severity="high",
        tokens_used_today=9_000,
        estimated_tokens_per_replay=5_000,
    )
    assert no_budget.status == "skipped_budget"

class _RepairCompletions:
    def __init__(self) -> None:
        self.calls = 0

    def create(self, **request):
        self.calls += 1
        effect = "no_change" if self.calls == 1 else "initial"
        arguments = {
            "pattern": "OnRemoteRequest",
            "schema_version": "1.0",
            "intent": "locate_entry_point",
            "intent_detail": "Locate the request entry point.",
            "expected_signal": "A matching method.",
            "previous_observation_effect": effect,
            "dependent_evidence_ids": [],
        }
        return {
            "choices": [
                {
                    "message": {
                        "tool_calls": [
                            {
                                "function": {
                                    "name": "find_symbols",
                                    "arguments": json.dumps(arguments),
                                }
                            }
                        ]
                    }
                }
            ]
        }


class _RepairClient:
    def __init__(self) -> None:
        self.chat = type("Chat", (), {})()
        self.chat.completions = _RepairCompletions()


def test_compatible_backend_repairs_invalid_receipt_at_most_once() -> None:
    from security_agent import OpenAICompatibleChatSecurityBackend, SecurityAgentTask
    from security_agent.model_loop import AgentState

    client = _RepairClient()
    backend = OpenAICompatibleChatSecurityBackend(
        tool_names=("find_symbols",),
        model="compatible-test",
        client=client,
    )

    action = backend.decide(
        AgentState(SecurityAgentTask("repair-case", "Locate the request entry point."))
    )

    assert action.receipt.valid
    assert action.receipt.previous_observation_effect == "initial"
    assert client.chat.completions.calls == 2

class _NoToolThenValidCompletions(_RepairCompletions):
    def create(self, **request):
        self.calls += 1
        if self.calls == 1:
            return {"choices": [{"message": {"content": "The investigation is complete."}}]}
        arguments = {
            "verdict": "inconclusive",
            "rationale": "No evidence was observed in this protocol fixture.",
            "evidence_ids": [],
        }
        return {
            "choices": [
                {
                    "message": {
                        "tool_calls": [
                            {
                                "function": {
                                    "name": "submit_security_conclusion",
                                    "arguments": json.dumps(arguments),
                                }
                            }
                        ]
                    }
                }
            ]
        }


def test_compatible_backend_repairs_plain_text_into_required_tool_call() -> None:
    from security_agent import OpenAICompatibleChatSecurityBackend, SecurityAgentTask
    from security_agent.model_loop import AgentState

    client = _RepairClient()
    client.chat.completions = _NoToolThenValidCompletions()
    backend = OpenAICompatibleChatSecurityBackend(
        tool_names=("find_symbols",),
        model="compatible-test",
        client=client,
    )

    conclusion = backend.decide(
        AgentState(SecurityAgentTask("plain-text-repair", "Finish through the tool protocol."))
    )

    assert conclusion.verdict == "inconclusive"
    assert client.chat.completions.calls == 2
