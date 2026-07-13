"""Schemas and hashing helpers for the Apache knowledge experiment."""

from __future__ import annotations

import hashlib
import json
from typing import Any

CONDITIONS = ("G0", "G1", "G2", "G3", "G4")
VERSIONS = ("2.4.49", "2.4.50", "2.4.51")
VERDICTS = (
    "investigate",
    "vulnerable",
    "incomplete_fix",
    "fixed",
    "insufficient_evidence",
)

TRACE_REQUIRED_FIELDS = (
    "run_id",
    "task_id",
    "target_version",
    "condition_id",
    "backend",
    "model",
    "prompt_hash",
    "knowledge_snapshot_hash",
    "retrieval_events",
    "knowledge_exposed",
    "knowledge_adopted",
    "hypothesis_events",
    "tool_events",
    "evidence_events",
    "claims",
    "final_verdict",
    "token_usage",
    "latency_ms",
    "errors",
)

# Agent-visible text must never contain these leak markers.
LEAK_MARKERS = (
    "CVE-2021-41773",
    "CVE-2021-42013",
    "CVE-2021",
    "gold_functions",
    "expected_verdict",
    "oracle_verdict",
)


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def sha256_json(obj: Any) -> str:
    payload = json.dumps(obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"))
    return sha256_text(payload)


def empty_trace_skeleton() -> dict[str, Any]:
    return {
        "run_id": "",
        "task_id": "",
        "target_version": "",
        "condition_id": "",
        "backend": "deterministic",
        "model": None,
        "prompt_hash": "",
        "knowledge_snapshot_hash": None,
        "retrieval_events": [],
        "knowledge_exposed": [],
        "knowledge_adopted": [],
        "hypothesis_events": [],
        "tool_events": [],
        "evidence_events": [],
        "claims": [],
        "final_verdict": "insufficient_evidence",
        "token_usage": None,
        "latency_ms": 0,
        "errors": [],
        "result_kind": "deterministic contract/smoke result",
    }


def validate_trace(trace: dict[str, Any]) -> list[str]:
    errors: list[str] = []
    for field in TRACE_REQUIRED_FIELDS:
        if field not in trace:
            errors.append(f"missing field: {field}")
    if trace.get("condition_id") not in CONDITIONS:
        errors.append(f"invalid condition_id: {trace.get('condition_id')}")
    if trace.get("target_version") not in VERSIONS:
        errors.append(f"invalid target_version: {trace.get('target_version')}")
    if trace.get("final_verdict") not in VERDICTS:
        errors.append(f"invalid final_verdict: {trace.get('final_verdict')}")
    if trace.get("backend") == "deterministic" and trace.get("token_usage") not in (None, {}):
        # Allow empty dict only if explicitly null preferred; enforce null.
        if trace.get("token_usage") is not None:
            errors.append("deterministic backend must set token_usage to null")
    return errors
