"""Create an auditable Task 15 sample using Windows sandbox error 1385."""

from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from pathlib import Path
from typing import Mapping, Sequence

from dig_mcp_gateway import (
    RecoveryAdvisedToolGatewayError,
    RecoveryAwareToolGateway,
    ToolDefinition,
    ToolGatewayError,
)
from execution_audit import DurableAuditJournal, FailureFingerprint, RunbookRegistry


ROOT = Path(__file__).resolve().parents[1]


class FailingSandboxGateway:
    def __init__(self) -> None:
        self.calls = 0

    @property
    def gateway_name(self) -> str:
        return "sandbox"

    def list_tools(self) -> tuple[ToolDefinition, ...]:
        return (ToolDefinition("apply_patch"),)

    def call_tool(self, name: str, arguments: Mapping[str, object]) -> Mapping[str, object]:
        self.calls += 1
        raise ToolGatewayError("CreateProcessWithLogonW failed: 1385")

    def metadata(self, tool_name: str | None = None) -> Mapping[str, object]:
        return {"service": "sandbox", "transport": "fake"}

    def close(self) -> None:
        return None


def _default_output() -> Path:
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    return ROOT / ".artifacts" / "operational-runbooks" / ("task15-" + stamp)


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=None)
    args = parser.parse_args(argv)
    output = (args.output or _default_output()).resolve()
    output.mkdir(parents=True, exist_ok=False)

    registry = RunbookRegistry(output / "runbooks.jsonl")
    fingerprint = FailureFingerprint.create(
        component="sandbox",
        operation="apply_patch",
        message="CreateProcessWithLogonW failed: 1385",
        category="environment",
        error_type="ToolGatewayError",
        retryable=False,
    )
    first = registry.observe_fingerprint(
        fingerprint,
        source_event_id="failure-1",
        trace_id="trace-1",
    )
    registry.update_draft(
        first.runbook_id,
        title="Windows sandbox logon failure 1385",
        recommended_actions=(
            "Use a controlled exact old-text to new-text replacement after validating one anchor.",
            "Request an approved process boundary when the exact replacement cannot express the edit.",
        ),
        forbidden_actions=(
            "Do not repeat the same sandbox launch without a changed precondition.",
        ),
        actor="human:task15-demo",
        reason="Repeated local failure has a deterministic safe fallback.",
    )
    registry.observe_fingerprint(
        fingerprint, source_event_id="failure-2", trace_id="trace-2"
    )
    registry.observe_fingerprint(
        fingerprint, source_event_id="failure-3", trace_id="trace-3"
    )
    registry.record_recovery(
        first.runbook_id, success=True, trace_id="trace-2", actor="smoke"
    )
    verified = registry.record_recovery(
        first.runbook_id, success=True, trace_id="trace-3", actor="smoke"
    )
    active = registry.transition(
        verified.runbook_id,
        "active",
        actor="ci:task15-smoke",
        reason="Deterministic smoke verified the fallback twice.",
    )

    child = FailingSandboxGateway()
    gateway = RecoveryAwareToolGateway(
        child,
        registry=registry,
        audit_journal=DurableAuditJournal(
            output / "operational-memory.jsonl",
            task_id="task15-smoke",
        ),
    )
    observed = []
    for attempt in (1, 2):
        try:
            gateway.call_tool("apply_patch", {"file": "example.py"})
        except RecoveryAdvisedToolGatewayError as exc:
            observed.append(
                {
                    "attempt": attempt,
                    "message": str(exc),
                    "recovery_hint": exc.recovery_hint,
                }
            )
    result = {
        "artifact_root": str(output),
        "runbook": registry.get(active.runbook_id).to_dict(),
        "lifecycle_seed_occurrences": 3,
        "gateway_child_calls": child.calls,
        "attempts": observed,
        "second_attempt_suppressed": (
            len(observed) == 2
            and observed[1]["recovery_hint"]["retry_suppressed"] is True
            and child.calls == 1
        ),
    }
    (output / "summary.json").write_text(
        json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True) + "\n",
        encoding="utf-8",
    )
    print(json.dumps(result, ensure_ascii=False, indent=2, sort_keys=True))


if __name__ == "__main__":
    main()
