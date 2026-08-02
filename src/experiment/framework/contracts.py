"""Versioned, deterministic contracts shared by offline experiments."""

from __future__ import annotations

import hashlib
import json
import math
import re
from dataclasses import asdict, dataclass, is_dataclass
from enum import Enum
from typing import Any, Mapping


SCHEMA_VERSION = "1.0"
TRACE_REQUIRED_FIELDS = (
    "schema_version",
    "run_id",
    "task_id",
    "condition_id",
    "repeat",
    "model",
    "prompt",
    "harness",
    "config",
    "source_snapshot_hash",
    "code_snapshot_hash",
    "knowledge_snapshot_hash",
    "run_snapshot_hash",
    "retrieval",
    "exposed",
    "adopted",
    "hypotheses",
    "tools",
    "evidence",
    "claims",
    "verdict",
    "token_usage",
    "latency_ms",
    "errors",
    "result_kind",
    "trace_hash",
)
_FORBIDDEN_TRACE_FIELDS = frozenset(
    {
        "wall_clock_time",
        "timestamp",
        "created_at",
        "updated_at",
        "ground_truth",
        "expected_code_evidence",
        "expected_knowledge_ids",
    }
)
_WALL_CLOCK_FIELDS = frozenset(
    {"wall_clock_time", "timestamp", "created_at", "updated_at", "captured_at"}
)
_FORBIDDEN_NESTED_FIELDS = frozenset(
    {
        "ground_truth",
        "expected_code_evidence",
        "expected_knowledge_ids",
        "patch",
        "patch_id",
        "provenance",
        "upstream_artifact",
        "commit",
        "commit_id",
        "issue",
        "issue_id",
    }
)
_FORBIDDEN_VALUE_TOKENS = _FORBIDDEN_NESTED_FIELDS | {
    "ground_truth",
    "expected_code_evidence",
    "expected_knowledge_ids",
}
_SEQUENCE_FIELDS = (
    "retrieval",
    "exposed",
    "adopted",
    "hypotheses",
    "tools",
    "evidence",
    "claims",
    "errors",
)
_ORDERED_TRACE_SEQUENCE_FIELDS = frozenset(
    {"retrieval", "exposed", "adopted", "retrieved_refs", "exposed_refs"}
)


def _jsonable(value: Any) -> Any:
    if isinstance(value, Enum):
        return value.value
    if is_dataclass(value):
        return _jsonable(asdict(value))
    if isinstance(value, Mapping):
        return {str(key): _jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_jsonable(item) for item in value]
    if isinstance(value, float) and not math.isfinite(value):
        raise ValueError("non-finite values are not valid experiment data")
    return value


def canonical_json(value: Any) -> str:
    """Serialize an object with a stable cross-platform byte representation."""

    return json.dumps(
        _jsonable(value),
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )


def stable_json_hash(value: Any) -> str:
    return hashlib.sha256(canonical_json(value).encode("utf-8")).hexdigest()


def _tokens(value: str) -> set[str]:
    return set(re.findall(r"[a-z0-9_]+", value.casefold()))


def _normalize_trace_value(
    value: Any,
    *,
    root: bool = False,
    preserve_sequence: bool = False,
) -> Any:
    """Drop wall-clock metadata without reordering semantic trace sequences."""

    if isinstance(value, Mapping):
        normalized: dict[str, Any] = {}
        for raw_key, raw_item in value.items():
            key = str(raw_key)
            lowered = key.casefold()
            if lowered in _WALL_CLOCK_FIELDS:
                continue
            if lowered in _FORBIDDEN_NESTED_FIELDS:
                raise ValueError("forbidden experiment trace field: {}".format(key))
            normalized[key] = _normalize_trace_value(
                raw_item,
                preserve_sequence=(
                    preserve_sequence
                    or lowered in _ORDERED_TRACE_SEQUENCE_FIELDS
                ),
            )
        return {key: normalized[key] for key in sorted(normalized)}
    if isinstance(value, (list, tuple)):
        normalized_items = [
            _normalize_trace_value(item, preserve_sequence=preserve_sequence)
            for item in value
        ]
        return (
            normalized_items
            if preserve_sequence
            else sorted(normalized_items, key=canonical_json)
        )
    if isinstance(value, str) and _tokens(value).intersection(_FORBIDDEN_VALUE_TOKENS):
        raise ValueError("forbidden experiment trace value")
    return _jsonable(value)


def _trace_leak_errors(value: Any, *, root: bool = False) -> list[str]:
    if isinstance(value, Mapping):
        errors: list[str] = []
        for raw_key, raw_item in value.items():
            key = str(raw_key)
            lowered = key.casefold()
            if lowered in _WALL_CLOCK_FIELDS:
                errors.append("wall-clock field is not persistable: {}".format(key))
            elif lowered in _FORBIDDEN_NESTED_FIELDS:
                errors.append("forbidden nested field: {}".format(key))
            errors.extend(_trace_leak_errors(raw_item))
        return errors
    if isinstance(value, (list, tuple)):
        return [error for item in value for error in _trace_leak_errors(item)]
    if isinstance(value, str) and _tokens(value).intersection(_FORBIDDEN_VALUE_TOKENS):
        return ["forbidden nested value"]
    return []


@dataclass(frozen=True)
class ExperimentTrace:
    """One final, schema-validated task result; persisted as canonical JSONL."""

    payload: dict[str, Any]

    @classmethod
    def create(
        cls,
        *,
        run_id: str,
        task_id: str,
        condition_id: str,
        repeat: int,
        model: Mapping[str, Any],
        prompt: Mapping[str, Any],
        harness: Mapping[str, Any],
        config: Mapping[str, Any],
        snapshots: Mapping[str, str],
        retrieval: list[dict[str, Any]],
        exposed: list[dict[str, Any]],
        adopted: list[dict[str, Any]],
        hypotheses: list[dict[str, Any]],
        tools: list[dict[str, Any]],
        evidence: list[dict[str, Any]],
        claims: list[dict[str, Any]],
        verdict: str,
        token_usage: int,
        latency_ms: int,
        errors: list[dict[str, Any]],
        result_kind: str,
    ) -> "ExperimentTrace":
        payload = {
            "schema_version": SCHEMA_VERSION,
            "run_id": run_id,
            "task_id": task_id,
            "condition_id": condition_id,
            "repeat": repeat,
            "model": dict(model),
            "prompt": dict(prompt),
            "harness": dict(harness),
            "config": dict(config),
            "source_snapshot_hash": snapshots.get("source", ""),
            "code_snapshot_hash": snapshots.get("code", ""),
            "knowledge_snapshot_hash": snapshots.get("knowledge", ""),
            "run_snapshot_hash": snapshots.get("run", ""),
            "retrieval": list(retrieval),
            "exposed": list(exposed),
            "adopted": list(adopted),
            "hypotheses": list(hypotheses),
            "tools": list(tools),
            "evidence": list(evidence),
            "claims": list(claims),
            "verdict": verdict,
            "token_usage": token_usage,
            "latency_ms": latency_ms,
            "errors": list(errors),
            "result_kind": result_kind,
        }
        payload = _normalize_trace_value(payload, root=True)
        payload["trace_hash"] = stable_json_hash(payload)
        errors_found = validate_trace(payload)
        if errors_found:
            raise ValueError("invalid ExperimentTrace: {}".format("; ".join(errors_found)))
        return cls(payload)

    def to_dict(self) -> dict[str, Any]:
        return json.loads(canonical_json(self.payload))


def validate_trace(value: Mapping[str, Any]) -> list[str]:
    """Return schema errors without mutating a trace under evaluation."""

    if not isinstance(value, Mapping):
        return ["trace must be an object"]
    errors: list[str] = []
    missing = [field for field in TRACE_REQUIRED_FIELDS if field not in value]
    if missing:
        errors.append("missing required fields: {}".format(", ".join(missing)))
    forbidden = sorted(_FORBIDDEN_TRACE_FIELDS.intersection(value))
    if forbidden:
        errors.append("forbidden trace fields: {}".format(", ".join(forbidden)))
    if errors:
        return errors
    errors.extend(_trace_leak_errors(value))
    if str(value["schema_version"]).split(".", 1)[0] != SCHEMA_VERSION.split(".", 1)[0]:
        errors.append("unsupported schema_version")
    for field in ("run_id", "task_id", "condition_id", "result_kind"):
        if not isinstance(value[field], str) or not value[field].strip():
            errors.append("{} must be a non-empty string".format(field))
    if not isinstance(value["repeat"], int) or isinstance(value["repeat"], bool) or value["repeat"] < 0:
        errors.append("repeat must be a non-negative integer")
    for field in ("model", "prompt", "harness", "config"):
        if not isinstance(value[field], Mapping):
            errors.append("{} must be an object".format(field))
    for field in (
        "source_snapshot_hash",
        "code_snapshot_hash",
        "knowledge_snapshot_hash",
        "run_snapshot_hash",
        "trace_hash",
    ):
        if not isinstance(value[field], str) or not value[field]:
            errors.append("{} must be a non-empty string".format(field))
    for field in _SEQUENCE_FIELDS:
        if not isinstance(value[field], list):
            errors.append("{} must be a list".format(field))
    if value["verdict"] not in {"vulnerable", "protected", "not_vulnerable", "inconclusive"}:
        errors.append("verdict is invalid")
    for field in ("token_usage", "latency_ms"):
        if not isinstance(value[field], int) or isinstance(value[field], bool) or value[field] < 0:
            errors.append("{} must be a non-negative integer".format(field))
    unhashed = {key: item for key, item in value.items() if key != "trace_hash"}
    if value["trace_hash"] != stable_json_hash(unhashed):
        errors.append("trace_hash does not match canonical trace content")
    return errors


def write_jsonl(path: Any, traces: list[Mapping[str, Any]]) -> str:
    """Validate and persist traces in deterministic condition/task/repeat order."""

    ordered = sorted(
        (dict(trace) for trace in traces),
        key=lambda trace: (
            str(trace["condition_id"]),
            str(trace["task_id"]),
            int(trace["repeat"]),
            str(trace["run_id"]),
        ),
    )
    invalid = [validate_trace(trace) for trace in ordered]
    if any(invalid):
        raise ValueError("refusing to write invalid ExperimentTrace JSONL")
    content = "".join(canonical_json(trace) + "\n" for trace in ordered)
    from pathlib import Path

    target = Path(path)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(content, encoding="utf-8")
    return stable_json_hash(ordered)
