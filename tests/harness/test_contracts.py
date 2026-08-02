from __future__ import annotations

import pytest

from harness.contracts import (
    AgentState,
    HarnessConfig,
    ProcessTrace,
    RunStatus,
    TraceEvent,
    Verdict,
)
from harness.sanitize import (
    AgentOutputError,
    sanitize_agent_output,
    sanitize_agent_visible,
    sanitize_trace_value,
)
from harness.state_machine import InvalidPhaseTransition, Phase, PhaseMachine


CONTROLLER_ONLY_KNOWLEDGE_FIELDS = (
    "expected_knowledge_ids",
    "knowledge_applicable_because",
    "invalid_when_evidence",
    "expected_static_facts",
)
DOTTED_FORBIDDEN_FIELDS = (
    "expected.code.evidence",
    "expected.knowledge.ids",
    "knowledge.applicable.because",
    "invalid.when.evidence",
    "expected.static.facts",
)


def _config() -> HarnessConfig:
    return HarnessConfig(
        condition_id="C4",
        model_id="scripted-model",
        prompt_hash="prompt-hash",
        harness_hash="harness-hash",
        source_snapshot_hash="source-hash",
        knowledge_snapshot_hash="knowledge-hash",
        tool_budget=5,
        token_budget=100,
        time_budget_seconds=30,
    )


def test_versioned_trace_preserves_reproducibility_and_audit_fields() -> None:
    config = _config()
    trace = ProcessTrace.create(run_id="run-1", task_id="case-1", config=config)
    event = TraceEvent(
        event_id="event-1",
        step_id="triage-1",
        event_type="agent",
        phase=Phase.TRIAGE,
        run_id="run-1",
        task_id="case-1",
        condition_id="C4",
        model_id=config.model_id,
        prompt_hash=config.prompt_hash,
        harness_hash=config.harness_hash,
        config_hash=config.content_hash(),
        source_snapshot_hash=config.source_snapshot_hash,
        knowledge_snapshot_hash=config.knowledge_snapshot_hash,
        retrieved=[{"card_id": "card-1"}],
        exposed=[{"entity_id": "function-1"}],
        adopted=[{"card_id": "card-1"}],
        hypotheses=[{"statement": "input reaches a sink", "citations": ["function-1"]}],
        tool={"name": "retrieve_for_state", "request_hash": "request-hash"},
        evidence=[{"ref": "function-1", "claim": "reachable"}],
        claims=[{"text": "risk remains"}],
        verdict=Verdict.INCONCLUSIVE,
        token_count=7,
        latency_ms=3,
        errors=[],
    )
    trace.append(event)

    serialized = trace.to_dict()

    assert serialized["schema_version"] == "1.0"
    assert serialized["run_id"] == "run-1"
    assert serialized["condition_id"] == "C4"
    assert serialized["model_hash"] == config.model_hash
    assert serialized["config_hash"] == config.content_hash()
    assert serialized["events"][0]["retrieved"] == [{"card_id": "card-1"}]
    assert serialized["events"][0]["tool"]["name"] == "retrieve_for_state"
    assert serialized["events"][0]["verdict"] == "inconclusive"
    assert ProcessTrace.from_dict(serialized).events == [event]


def test_agent_state_keeps_run_status_independent_from_phase() -> None:
    state = AgentState.create(run_id="run-1", task_id="case-1", config=_config())

    assert state.phase is Phase.INIT
    assert state.run_status is RunStatus.PENDING

    running = state.with_run_status(RunStatus.RUNNING)
    advanced = PhaseMachine().transition(running, Phase.INDEX)

    assert advanced.phase is Phase.INDEX
    assert advanced.run_status is RunStatus.RUNNING
    assert advanced.config_hash == _config().content_hash()


def test_state_machine_rejects_any_transition_outside_single_normal_path() -> None:
    state = AgentState.create(run_id="run-1", task_id="case-1", config=_config())
    machine = PhaseMachine()

    with pytest.raises(InvalidPhaseTransition):
        machine.transition(state, Phase.ANALYZE)

    assert machine.transition(state, Phase.INDEX).phase is Phase.INDEX


@pytest.mark.parametrize(
    "payload",
    [
        {"candidate_ids": ["entry"], "verdict": "vulnerable"},
        {"hypothesis": "x", "expected_code_evidence": ["secret"]},
        {"ground_truth": {"verdict": "protected"}},
    ],
)
def test_agent_output_sanitizer_rejects_ground_truth_markers_and_verdict_labels(
    payload: dict,
) -> None:
    with pytest.raises(AgentOutputError):
        sanitize_agent_output(payload, allowed_fields={"candidate_ids", "hypothesis"})


@pytest.mark.parametrize("field", CONTROLLER_ONLY_KNOWLEDGE_FIELDS)
def test_agent_visible_sanitizer_rejects_controller_only_knowledge_fields(field: str) -> None:
    with pytest.raises(AgentOutputError):
        sanitize_agent_visible({"task": {"metadata": {field: ["controller-only"]}}})


@pytest.mark.parametrize("field", DOTTED_FORBIDDEN_FIELDS)
def test_agent_visible_sanitizer_rejects_dotted_forbidden_fields(field: str) -> None:
    with pytest.raises(AgentOutputError):
        sanitize_agent_visible({"task": {"metadata": {field: ["controller-only"]}}})


def test_agent_visible_sanitizer_allows_non_field_substrings_in_prose() -> None:
    payload = {"note": "unexpected static facts are ordinary review prose"}

    assert sanitize_agent_visible(payload) == payload


def test_trace_sanitizer_allows_non_field_substrings_in_prose() -> None:
    payload = {"claim": "unexpected static facts are ordinary review prose"}

    assert sanitize_trace_value(payload) == payload
