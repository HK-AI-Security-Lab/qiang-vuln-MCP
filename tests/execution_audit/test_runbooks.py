from __future__ import annotations

from execution_audit import (
    FailureFingerprint,
    RunbookLifecyclePolicy,
    RunbookRegistry,
    normalize_error_message,
)


def _fingerprint() -> FailureFingerprint:
    return FailureFingerprint.create(
        component="sandbox",
        operation="apply_patch",
        message="CreateProcessWithLogonW failed: 1385",
        category="environment",
        error_type="ToolGatewayError",
        retryable=False,
        platform="windows",
    )


def test_fingerprint_masks_paths_and_detects_windows_error_code() -> None:
    first = FailureFingerprint.create(
        component="sandbox",
        operation="patch",
        message=r"CreateProcess C:\\Users\\alice\\one.py failed: 1385",
        category="environment",
        error_type="ToolGatewayError",
        platform="windows",
        retryable=False,
    )
    second = FailureFingerprint.create(
        component="sandbox",
        operation="edit",
        message=r"CreateProcess D:\\work\\bob\\two.py failed: 1385",
        category="environment",
        error_type="ToolGatewayError",
        platform="windows",
        retryable=False,
    )

    assert normalize_error_message(r"C:\\Users\\alice\\one.py") == "<path>"
    assert first.code == "1385"
    assert first.fingerprint_id == second.fingerprint_id


def test_candidate_verifies_only_with_repeat_and_recovery_evidence(tmp_path) -> None:
    registry = RunbookRegistry(tmp_path / "runbooks.jsonl")
    fingerprint = _fingerprint()
    record = registry.observe_fingerprint(
        fingerprint, source_event_id="e1", trace_id="t1"
    )
    record = registry.update_draft(
        record.runbook_id,
        title="Windows sandbox error 1385",
        recommended_actions=("Use the reviewed exact replacement fallback.",),
        forbidden_actions=("Do not repeat an unchanged sandbox launch.",),
        actor="human:reviewer",
        reason="The recovery is deterministic and bounded.",
    )
    registry.observe_fingerprint(fingerprint, source_event_id="e2", trace_id="t2")
    registry.observe_fingerprint(fingerprint, source_event_id="e3", trace_id="t3")
    registry.record_recovery(record.runbook_id, success=True, trace_id="t2")
    verified = registry.record_recovery(
        record.runbook_id, success=True, trace_id="t3"
    )

    assert verified.state == "verified"
    assert verified.occurrence_count == 3
    assert verified.recovery_success_rate == 1.0


def test_activation_is_explicit_and_repeated_failure_retires(tmp_path) -> None:
    policy = RunbookLifecyclePolicy(
        min_occurrences_to_verify=1,
        min_distinct_traces_to_verify=1,
        min_recovery_attempts_to_verify=1,
        min_recovery_success_rate=1.0,
        max_consecutive_recovery_failures=3,
    )
    registry = RunbookRegistry(tmp_path / "runbooks.jsonl", policy=policy)
    record = registry.observe_fingerprint(
        _fingerprint(), source_event_id="e1", trace_id="t1"
    )
    registry.update_draft(
        record.runbook_id,
        title="Windows sandbox error 1385",
        recommended_actions=("Use the reviewed exact replacement fallback.",),
        actor="human:reviewer",
        reason="Reviewed recovery.",
    )
    verified = registry.record_recovery(
        record.runbook_id, success=True, trace_id="t1"
    )
    assert verified.state == "verified"

    try:
        registry.transition(
            record.runbook_id,
            "active",
            actor="policy:auto",
            reason="not an approval",
        )
    except ValueError as exc:
        assert "human: or ci:" in str(exc)
    else:
        raise AssertionError("automatic activation must be rejected")

    active = registry.transition(
        record.runbook_id,
        "active",
        actor="ci:task15",
        reason="CI smoke passed.",
    )
    assert active.state == "active"
    assert len(registry.active_documents()) == 1

    registry.record_recovery(active.runbook_id, success=False, trace_id="bad-1")
    registry.record_recovery(active.runbook_id, success=False, trace_id="bad-2")
    retired = registry.record_recovery(
        active.runbook_id, success=False, trace_id="bad-3"
    )
    assert retired.state == "retired"
    assert registry.active_documents() == ()


def test_expired_active_runbook_retires_on_explicit_evaluation(tmp_path) -> None:
    policy = RunbookLifecyclePolicy(
        min_occurrences_to_verify=1,
        min_distinct_traces_to_verify=1,
        min_recovery_attempts_to_verify=1,
        min_recovery_success_rate=1.0,
    )
    registry = RunbookRegistry(tmp_path / "runbooks.jsonl", policy=policy)
    record = registry.observe_fingerprint(
        _fingerprint(), source_event_id="e1", trace_id="t1"
    )
    registry.update_draft(
        record.runbook_id,
        title="Expired recovery",
        recommended_actions=("Use a reviewed fallback.",),
        actor="human:test",
        reason="Expiry test.",
        expires_at="2000-01-01T00:00:00+00:00",
    )
    registry.record_recovery(record.runbook_id, success=True, trace_id="t1")
    active = registry.transition(
        record.runbook_id,
        "active",
        actor="ci:test",
        reason="Activation before scheduled expiry evaluation.",
    )
    assert active.state == "active"

    evaluated = registry.evaluate_all()

    assert evaluated[0].state == "retired"
    assert evaluated[0].reason == "runbook applicability expired"