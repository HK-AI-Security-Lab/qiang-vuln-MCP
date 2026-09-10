"""Auditable decision receipts layered over ordinary agent execution traces.

The receipt records concise, structured justifications. It intentionally does not
request or store hidden chain-of-thought.
"""

from __future__ import annotations

import json
from hashlib import sha256
from pathlib import Path
from typing import Any, Iterable, Mapping
from uuid import uuid4

from .model_loop import AgentRunResult

AUDIT_SCHEMA_VERSION = "1.0"


def _canonical_hash(value: Mapping[str, Any]) -> str:
    payload = json.dumps(
        value, ensure_ascii=False, sort_keys=True, separators=(",", ":")
    ).encode("utf-8")
    return sha256(payload).hexdigest()


def _evidence_from_response(response: Mapping[str, Any]) -> list[dict[str, Any]]:
    result = response.get("result")
    evidence = result.get("evidence", []) if isinstance(result, Mapping) else []
    returned: list[dict[str, Any]] = []
    for item in evidence if isinstance(evidence, list) else []:
        if not isinstance(item, Mapping):
            continue
        returned.append(
            {
                "evidence_id": str(item.get("evidence_id", "")),
                "kind": str(item.get("kind", "")),
                "summary": str(item.get("summary", ""))[:4000],
                "source_uri": str(item.get("source_uri", "")),
                "location": item.get("location"),
            }
        )
    return returned


def build_decision_trace(
    run: AgentRunResult,
    *,
    causal_replay: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Build a human-readable trace and an explicit evidence contribution graph."""

    final_ids = set(run.conclusion.evidence_ids)
    retrieved_ids: set[str] = set()
    dependency_ids: set[str] = set()
    steps: list[dict[str, Any]] = []

    for index, step in enumerate(run.steps):
        returned = _evidence_from_response(step.response)
        for item in returned:
            if item["evidence_id"]:
                retrieved_ids.add(item["evidence_id"])
            item["used_in_final_conclusion"] = item["evidence_id"] in final_ids
        dependency_ids.update(step.action.relied_on_evidence_ids)

        if index + 1 < len(run.steps):
            effect = run.steps[index + 1].action.receipt.previous_observation_effect
        else:
            effect = run.conclusion.rationale
        steps.append(
            {
                "sequence": step.sequence,
                "span": {
                    "name": f"execute_tool {step.action.name}",
                    "started_at": step.started_at,
                    "ended_at": step.ended_at,
                    "duration_ms": step.duration_ms,
                    "status": "ok" if step.response.get("ok") else "error",
                },
                "decision_receipt": {
                    "selected_tool": step.action.name,
                    "arguments": dict(step.action.arguments),
                    **step.action.receipt.to_dict(),
                },
                "observation": {
                    "ok": bool(step.response.get("ok")),
                    "evidence": returned,
                    "evidence_count": len(returned),
                    "error": step.response.get("error"),
                    "result_hash": _canonical_hash(dict(step.response)),
                },
                "declared_effect_on_next_decision": effect,
            }
        )

    cited_ids = final_ids & retrieved_ids
    return {
        "schema_version": AUDIT_SCHEMA_VERSION,
        "task_id": run.task_id,
        "steps": steps,
        "conclusion": {
            "verdict": run.conclusion.verdict,
            "rationale": run.conclusion.rationale,
            "evidence_ids": list(run.conclusion.evidence_ids),
            "document_evidence_count": sum(
                value.startswith("doc_ev_") for value in cited_ids
            ),
            "code_evidence_count": sum(
                not value.startswith("doc_ev_") for value in cited_ids
            ),
        },
        "evidence_contribution": {
            "retrieved_evidence_ids": sorted(retrieved_ids),
            "claimed_dependency_evidence_ids": sorted(
                dependency_ids & retrieved_ids
            ),
            "cited_in_final_conclusion_ids": sorted(cited_ids),
            "retrieved_but_uncited_ids": sorted(retrieved_ids - final_ids),
            "invalid_dependency_ids": sorted(dependency_ids - retrieved_ids),
            "causal_contribution": dict(causal_replay) if causal_replay else {
                "status": "not_measured",
                "reason": (
                    "A trace proves exposure and declared use, not causality. "
                    "Causal contribution requires a controlled counterfactual rerun."
                ),
            },
        },
    }


def _events(trace: Mapping[str, Any], trace_id: str) -> Iterable[dict[str, Any]]:
    yield {
        "event_type": "agent.run.started",
        "trace_id": trace_id,
        "task_id": trace["task_id"],
    }
    for step in trace["steps"]:
        yield {
            "event_type": "agent.tool.completed",
            "trace_id": trace_id,
            "task_id": trace["task_id"],
            **step,
        }
    yield {
        "event_type": "agent.run.concluded",
        "trace_id": trace_id,
        "task_id": trace["task_id"],
        "conclusion": trace["conclusion"],
        "evidence_contribution": trace["evidence_contribution"],
    }


def append_decision_trace_jsonl(
    run: AgentRunResult,
    path: str | Path,
    *,
    trace_id: str | None = None,
    causal_replay: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """Append a hash-chained local receipt and return its readable snapshot."""

    trace = build_decision_trace(run, causal_replay=causal_replay)
    output = Path(path)
    output.parent.mkdir(parents=True, exist_ok=True)
    previous_hash = ""
    if output.is_file():
        lines = [line for line in output.read_text(encoding="utf-8").splitlines() if line]
        if lines:
            last = json.loads(lines[-1])
            previous_hash = str(last.get("event_hash", ""))

    active_trace_id = trace_id or uuid4().hex
    with output.open("a", encoding="utf-8", newline="\n") as stream:
        for sequence, raw_event in enumerate(_events(trace, active_trace_id)):
            event = {
                "schema_version": AUDIT_SCHEMA_VERSION,
                "sequence": sequence,
                "previous_event_hash": previous_hash,
                **raw_event,
            }
            event_hash = _canonical_hash(event)
            event["event_hash"] = event_hash
            stream.write(json.dumps(event, ensure_ascii=False, sort_keys=True) + "\n")
            previous_hash = event_hash
    return trace

def verify_decision_trace_jsonl(path: str | Path) -> bool:
    """Verify event hashes and linkage for an entire local receipt file."""

    previous_hash = ""
    for line in Path(path).read_text(encoding="utf-8").splitlines():
        if not line:
            continue
        event = json.loads(line)
        recorded_hash = str(event.pop("event_hash", ""))
        if str(event.get("previous_event_hash", "")) != previous_hash:
            return False
        if not recorded_hash or _canonical_hash(event) != recorded_hash:
            return False
        previous_hash = recorded_hash
    return True
