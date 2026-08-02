"""Reject untrusted Agent payloads that could leak or control evaluation labels."""

from __future__ import annotations

import json
import re
from typing import Any, Iterable, Mapping


class AgentOutputError(ValueError):
    """An Agent message violated the agent-visible message contract."""


class TraceSanitizationError(ValueError):
    """A trace or checkpoint value contains an evaluation-only marker."""


_FORBIDDEN_KEYS = frozenset(
    {
        "verdict",
        "expected_code_evidence",
        "expected_knowledge_ids",
        "knowledge_applicable_because",
        "invalid_when_evidence",
        "expected_static_facts",
        "ground_truth",
        "groundtruth",
        "gold_label",
        "gold_verdict",
    }
)
_FORBIDDEN_TRACE_KEYS = _FORBIDDEN_KEYS - {"verdict"}
_FORBIDDEN_GROUND_TRUTH_PATTERNS = (
    re.compile(r"(?<![a-z0-9])expected[^a-z0-9]*code[^a-z0-9]*evidence(?![a-z0-9])", re.I),
    re.compile(r"(?<![a-z0-9])expected[^a-z0-9]*knowledge[^a-z0-9]*ids?(?![a-z0-9])", re.I),
    re.compile(
        r"(?<![a-z0-9])knowledge[^a-z0-9]*applicable[^a-z0-9]*because(?![a-z0-9])",
        re.I,
    ),
    re.compile(r"(?<![a-z0-9])invalid[^a-z0-9]*when[^a-z0-9]*evidence(?![a-z0-9])", re.I),
    re.compile(r"(?<![a-z0-9])expected[^a-z0-9]*static[^a-z0-9]*facts?(?![a-z0-9])", re.I),
    re.compile(r"(?<![a-z0-9])ground[^a-z0-9]*truth(?![a-z0-9])", re.I),
    re.compile(r"(?<![a-z0-9])gold[^a-z0-9]*keywords?(?![a-z0-9])", re.I),
    re.compile(r"(?<![a-z0-9])gold[^a-z0-9]*verdict(?![a-z0-9])", re.I),
    re.compile(r"(?<![a-z0-9])gold[^a-z0-9]*label(?![a-z0-9])", re.I),
)


def _normalized_key(value: Any) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str(value).strip().casefold()).strip("_")


def _contains_ground_truth_marker(value: Any) -> bool:
    text = str(value)
    return any(pattern.search(text) for pattern in _FORBIDDEN_GROUND_TRUTH_PATTERNS)


def _validate_visible(value: Any) -> None:
    if isinstance(value, Mapping):
        for key, nested in value.items():
            normalized = _normalized_key(key)
            if normalized in _FORBIDDEN_KEYS or _contains_ground_truth_marker(key):
                raise AgentOutputError("agent-visible data contains a forbidden field")
            _validate_visible(nested)
        return
    if isinstance(value, (list, tuple)):
        for nested in value:
            _validate_visible(nested)
        return
    if isinstance(value, str):
        if _contains_ground_truth_marker(value):
            raise AgentOutputError("agent-visible data contains a forbidden marker")


def sanitize_agent_visible(value: Any) -> Any:
    """Validate and deep-copy task/MCP data before it enters an Agent message or trace."""

    _validate_visible(value)
    try:
        return json.loads(json.dumps(value, ensure_ascii=False, sort_keys=True))
    except (TypeError, ValueError) as exc:
        raise AgentOutputError("agent-visible data must be JSON serializable") from exc


def sanitize_agent_output(
    payload: Mapping[str, Any],
    *,
    allowed_fields: Iterable[str],
) -> dict[str, Any]:
    """Validate a worker output against its exact stage-specific schema."""

    if not isinstance(payload, Mapping):
        raise AgentOutputError("Agent output must be an object")
    allowed = {_normalized_key(item) for item in allowed_fields}
    actual = {_normalized_key(item) for item in payload}
    unknown = actual - allowed
    if unknown:
        raise AgentOutputError("Agent output contains an unapproved field")
    _validate_visible(payload)
    sanitized = sanitize_agent_visible(dict(payload))
    if not isinstance(sanitized, dict):
        raise AgentOutputError("Agent output must remain an object")
    return sanitized


def sanitize_trace_value(value: Any) -> Any:
    """Deep-copy a JSON value and reject evaluation-only markers at every depth.

    Trace contracts intentionally retain the final ``verdict`` field. This
    validator therefore rejects only ground-truth-derived variants such as
    ``gold verdict`` and never the ordinary final verdict itself.
    """

    _validate_trace_value(value)
    try:
        return json.loads(json.dumps(value, ensure_ascii=False, sort_keys=True))
    except (TypeError, ValueError) as exc:
        raise TraceSanitizationError("trace values must be JSON serializable") from exc


def _validate_trace_value(value: Any) -> None:
    if isinstance(value, Mapping):
        for key, nested in value.items():
            if (
                _normalized_key(key) in _FORBIDDEN_TRACE_KEYS
                or _contains_ground_truth_marker(key)
            ):
                raise TraceSanitizationError("trace contains a forbidden ground-truth field")
            _validate_trace_value(nested)
        return
    if isinstance(value, (list, tuple)):
        for nested in value:
            _validate_trace_value(nested)
        return
    if isinstance(value, str) and _contains_ground_truth_marker(value):
        raise TraceSanitizationError("trace contains a forbidden ground-truth marker")

