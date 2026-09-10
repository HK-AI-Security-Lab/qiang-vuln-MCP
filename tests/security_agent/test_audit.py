from __future__ import annotations

import json

from code_knowledge.security_contracts import SecurityConclusion
from security_agent import (
    DecisionReceipt,
    append_decision_trace_jsonl,
    build_decision_trace,
    verify_decision_trace_jsonl,
)
from security_agent.model_loop import AgentRunResult, AgentStep, ToolCall
from security_agent.openai_backend import OpenAIResponsesSecurityBackend


def _run() -> AgentRunResult:
    doc_step = AgentStep(
        sequence=0,
        action=ToolCall(
            "search_documents",
            {"query": "IPC token validation"},
            receipt=DecisionReceipt(
                schema_version="1.0",
                intent="search_security_requirement",
                intent_detail="Find the documented security invariant.",
                expected_signal="A requirement to validate the interface token.",
                previous_observation_effect="initial",
            ),
        ),
        response={
            "ok": True,
            "result": {
                "evidence": [
                    {
                        "evidence_id": "doc_ev_1",
                        "kind": "document_section",
                        "summary": "Validate the token before dispatch.",
                    }
                ]
            },
        },
        started_at="2026-08-03T00:00:00+00:00",
        ended_at="2026-08-03T00:00:00.010000+00:00",
        duration_ms=10.0,
    )
    code_step = AgentStep(
        sequence=1,
        action=ToolCall(
            "find_symbols",
            {"pattern": "OnRemoteRequest"},
            receipt=DecisionReceipt(
                schema_version="1.0",
                intent="locate_entry_point",
                intent_detail="Locate the code that should implement the invariant.",
                expected_signal="The request entry point and its source location.",
                previous_observation_effect="narrows_scope",
                dependent_evidence_ids=("doc_ev_1",),
            ),
        ),
        response={
            "ok": True,
            "result": {
                "evidence": [
                    {
                        "evidence_id": "code_ev_1",
                        "kind": "find_symbols",
                        "summary": "Found OnRemoteRequest.",
                    }
                ]
            },
        },
        duration_ms=3.0,
    )
    return AgentRunResult(
        "audit-case",
        SecurityConclusion(
            verdict="vulnerable",
            rationale="The entry point lacks the documented check.",
            evidence_ids=("doc_ev_1", "code_ev_1"),
        ),
        (doc_step, code_step),
    )


def test_trace_distinguishes_exposure_declared_use_and_unmeasured_causality(tmp_path) -> None:
    trace = build_decision_trace(_run())

    contribution = trace["evidence_contribution"]
    assert contribution["retrieved_evidence_ids"] == ["code_ev_1", "doc_ev_1"]
    assert contribution["claimed_dependency_evidence_ids"] == ["doc_ev_1"]
    assert contribution["cited_in_final_conclusion_ids"] == ["code_ev_1", "doc_ev_1"]
    assert contribution["causal_contribution"]["status"] == "not_measured"
    assert trace["steps"][0]["decision_receipt"]["arguments"]["query"] == "IPC token validation"
    assert (
        trace["steps"][1]["decision_receipt"]["previous_observation_effect"]
        == "narrows_scope"
    )

    path = tmp_path / "trace.jsonl"
    append_decision_trace_jsonl(_run(), path, trace_id="fixed-trace")
    events = [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines()]
    assert [event["event_type"] for event in events] == [
        "agent.run.started",
        "agent.tool.completed",
        "agent.tool.completed",
        "agent.run.concluded",
    ]
    assert events[1]["previous_event_hash"] == events[0]["event_hash"]
    assert events[-1]["previous_event_hash"] == events[-2]["event_hash"]
    assert verify_decision_trace_jsonl(path)


def test_model_receipt_fields_are_validated_and_not_forwarded_to_mcp_arguments() -> None:
    backend = OpenAIResponsesSecurityBackend(
        tool_names=("find_symbols",), client=object()
    )
    call = backend._tool_call(
        "find_symbols",
        {
            "pattern": "OnRemoteRequest",
            "schema_version": "1.0",
            "intent": "locate_entry_point",
            "intent_detail": "Locate the entry point.",
            "expected_signal": "A matching method.",
            "previous_observation_effect": "initial",
            "dependent_evidence_ids": [],
        },
        is_initial=True,
    )

    assert call.arguments == {"pattern": "OnRemoteRequest"}
    assert call.receipt.intent == "locate_entry_point"
    assert call.receipt.valid