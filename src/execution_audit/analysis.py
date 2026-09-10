"""Deterministic realtime signals and coarse failure attribution.

This module never calls a model.  Findings are intentionally small, versioned
and tied back to source audit-event IDs so offline summaries remain auditable.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from typing import Any, Protocol, runtime_checkable


ANALYSIS_SCHEMA_VERSION = "1.0"
FAILURE_CATEGORIES = ("model", "environment", "component", "input_data", "unknown")
FAILURE_CONFIDENCE = ("low", "medium", "high")

_MODEL_PROTOCOL_MARKERS = (
    "agentprotocolerror",
    "decisionreceipterror",
    "protocol",
    "schema",
    "structured output",
    "tool call",
    "invalid receipt",
    "unsupported conclusion",
    "references evidence not observed",
)
_ENVIRONMENT_MARKERS = (
    "timeout",
    "timed out",
    "connection",
    "network",
    "dns",
    "certificate",
    "ssl",
    "tls",
    "rate limit",
    "429",
    "authentication",
    "unauthorized",
    "endpoint outage",
    "service unavailable",
    "docker daemon",
    "cannot connect",
    "no space",
    "out of memory",
    "oom",
    "resource exhausted",
    "createprocess",
    "subprocess",
    "toolchain",
    "compiler",
    "compile",
    "linker",
    "virtual machine",
    " hdc ",
    "device offline",
)
_NON_RETRYABLE_ENVIRONMENT_MARKERS = (
    "authentication",
    "unauthorized",
    "forbidden",
    "invalid api key",
    "1385",
    "logon type",
)
_EVIDENCE_TOOLS = frozenset(
    {
        "find_symbols",
        "read_symbol",
        "get_call_graph",
        "get_control_flow",
        "get_data_flow",
        "search_documents",
        "read_document_section",
    }
)


@dataclass(frozen=True)
class FailureAttribution:
    category: str
    component: str
    code: str
    summary: str
    confidence: str
    retryable: bool | None
    rule_id: str
    source_event_ids: tuple[str, ...]
    execution_ids: tuple[str, ...] = ()

    def __post_init__(self) -> None:
        if self.category not in FAILURE_CATEGORIES:
            raise ValueError("unsupported failure category")
        if self.confidence not in FAILURE_CONFIDENCE:
            raise ValueError("unsupported failure confidence")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": ANALYSIS_SCHEMA_VERSION,
            "category": self.category,
            "component": self.component,
            "code": self.code,
            "summary": self.summary,
            "confidence": self.confidence,
            "retryable": self.retryable,
            "rule_id": self.rule_id,
            "source_event_ids": list(self.source_event_ids),
            "execution_ids": list(self.execution_ids),
        }


@dataclass(frozen=True)
class AnalysisFinding:
    event_type: str
    payload: Mapping[str, Any]


@runtime_checkable
class RealtimeEventAnalyzer(Protocol):
    def observe(self, event: Mapping[str, Any]) -> Sequence[AnalysisFinding]:
        """Observe one persisted event and return zero or more derived findings."""


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _execution(event: Mapping[str, Any]) -> Mapping[str, Any]:
    return _mapping(event.get("execution"))


def _snapshot(audited_value: Any) -> Any:
    return _mapping(audited_value).get("snapshot")


def _error_details(event: Mapping[str, Any]) -> tuple[str, str, str]:
    execution = _execution(event)
    error = _mapping(execution.get("error"))
    error_type = str(error.get("type", ""))
    message = str(error.get("message", ""))
    code = str(error.get("code", ""))
    output = _snapshot(execution.get("output"))
    output_error = _mapping(_mapping(output).get("error"))
    if not code:
        code = str(output_error.get("code", ""))
    if not message:
        message = str(output_error.get("message", ""))
    if not error_type and output_error:
        error_type = "OperationError"
    return error_type, code, message


def _component_name(event: Mapping[str, Any]) -> str:
    execution = _execution(event)
    component = str(execution.get("component", "unknown"))
    metadata = _mapping(execution.get("metadata"))
    for key in ("service", "backend", "tool", "runtime", "runner"):
        value = metadata.get(key)
        if isinstance(value, str) and value:
            return value
    return component


def _is_failure(event: Mapping[str, Any]) -> bool:
    event_type = str(event.get("event_type", ""))
    if event_type.startswith("analysis."):
        return False
    execution = _execution(event)
    return event_type.endswith(".failed") or execution.get("status") == "error"


def classify_failure_event(event: Mapping[str, Any]) -> FailureAttribution | None:
    """Classify one failed event without inferring beyond visible execution facts."""

    if not _is_failure(event):
        return None
    execution = _execution(event)
    event_type = str(event.get("event_type", ""))
    execution_component = str(execution.get("component", ""))
    error_type, error_code, message = _error_details(event)
    combined = " {} {} {} {} ".format(
        event_type, error_type, error_code, message
    ).lower()
    component = _component_name(event)
    source_event_id = str(event.get("event_id", ""))
    execution_id = str(execution.get("execution_id", ""))
    common = {
        "component": component,
        "source_event_ids": (source_event_id,) if source_event_id else (),
        "execution_ids": (execution_id,) if execution_id else (),
    }

    if execution_component == "external_command" or event_type.startswith("external.command"):
        retryable = not any(marker in combined for marker in _NON_RETRYABLE_ENVIRONMENT_MARKERS)
        return FailureAttribution(
            category="environment",
            code="external_environment",
            summary="External command or toolchain execution failed.",
            confidence="high",
            retryable=retryable,
            rule_id="failure.external_command.v1",
            **common,
        )

    if execution_component == "model" or event_type.startswith("model."):
        if any(marker in combined for marker in _MODEL_PROTOCOL_MARKERS):
            return FailureAttribution(
                category="model",
                code="model_protocol",
                summary="Model output violated the structured decision protocol.",
                confidence="high",
                retryable=True,
                rule_id="failure.model_protocol.v1",
                **common,
            )
        if any(marker in combined for marker in _ENVIRONMENT_MARKERS):
            retryable = not any(
                marker in combined for marker in _NON_RETRYABLE_ENVIRONMENT_MARKERS
            )
            return FailureAttribution(
                category="environment",
                code="model_endpoint",
                summary="The model endpoint or its transport environment failed.",
                confidence="high",
                retryable=retryable,
                rule_id="failure.model_endpoint.v1",
                **common,
            )
        return FailureAttribution(
            category="unknown",
            code="model_unknown",
            summary="A model execution failed without enough facts to separate output and endpoint causes.",
            confidence="low",
            retryable=None,
            rule_id="failure.model_unknown.v1",
            **common,
        )

    if execution_component == "mcp_tool" or event_type.startswith("mcp.tool"):
        if error_code == "invalid_input" or "invalid_input" in combined:
            return FailureAttribution(
                category="input_data",
                code="invalid_tool_input",
                summary="The MCP tool received invalid or out-of-contract input.",
                confidence="high",
                retryable=False,
                rule_id="failure.mcp_invalid_input.v1",
                **common,
            )
        if any(marker in combined for marker in _ENVIRONMENT_MARKERS):
            return FailureAttribution(
                category="environment",
                code="mcp_environment",
                summary="The MCP call failed because its runtime environment or dependency was unavailable.",
                confidence="medium",
                retryable=True,
                rule_id="failure.mcp_environment.v1",
                **common,
            )
        return FailureAttribution(
            category="component",
            code="mcp_component",
            summary="The MCP service or provider failed while handling a valid execution boundary.",
            confidence="medium",
            retryable=None,
            rule_id="failure.mcp_component.v1",
            **common,
        )

    if any(marker in combined for marker in _MODEL_PROTOCOL_MARKERS):
        return FailureAttribution(
            category="model",
            code="agent_protocol",
            summary="The agent rejected a model decision or conclusion contract.",
            confidence="high",
            retryable=True,
            rule_id="failure.agent_protocol.v1",
            **common,
        )
    if any(marker in combined for marker in _ENVIRONMENT_MARKERS):
        return FailureAttribution(
            category="environment",
            code="runtime_environment",
            summary="The run failed in its execution environment.",
            confidence="medium",
            retryable=True,
            rule_id="failure.runtime_environment.v1",
            **common,
        )
    return FailureAttribution(
        category="unknown",
        code="unclassified_failure",
        summary="The visible event does not contain enough facts for coarse attribution.",
        confidence="low",
        retryable=None,
        rule_id="failure.unknown.v1",
        **common,
    )


@dataclass(frozen=True)
class _QueryObservation:
    event_id: str
    execution_id: str
    operation: str
    status: str
    evidence_count: int | None


def _operation(event: Mapping[str, Any]) -> str:
    return str(_execution(event).get("operation", ""))


def _query_key(event: Mapping[str, Any]) -> str:
    execution = _execution(event)
    input_snapshot = _snapshot(execution.get("input"))
    arguments = _mapping(input_snapshot).get("arguments")
    if not isinstance(arguments, Mapping):
        arguments = {"input_sha256": _mapping(execution.get("input")).get("sha256", "")}
    encoded = json.dumps(
        {"operation": _operation(event), "arguments": arguments},
        ensure_ascii=False,
        allow_nan=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _evidence_count(event: Mapping[str, Any]) -> int | None:
    output = _snapshot(_execution(event).get("output"))
    result = _mapping(_mapping(output).get("result"))
    evidence = result.get("evidence")
    if isinstance(evidence, list):
        return len(evidence)
    return None


class LightweightRealtimeAnalyzer:
    """Detect a few high-signal conditions without blocking on external work."""

    def __init__(self, *, zero_evidence_threshold: int = 2) -> None:
        if zero_evidence_threshold < 2:
            raise ValueError("zero_evidence_threshold must be at least 2")
        self.zero_evidence_threshold = zero_evidence_threshold
        self._trace_id = ""
        self._queries: dict[str, _QueryObservation] = {}
        self._zero_streak: list[_QueryObservation] = []
        self._recent_root_failure = ""

    def _reset(self, trace_id: str) -> None:
        self._trace_id = trace_id
        self._queries.clear()
        self._zero_streak.clear()
        self._recent_root_failure = ""

    def observe(self, event: Mapping[str, Any]) -> Sequence[AnalysisFinding]:
        event_type = str(event.get("event_type", ""))
        if event_type.startswith("analysis."):
            return ()
        trace_id = str(event.get("trace_id", ""))
        if trace_id and trace_id != self._trace_id:
            self._reset(trace_id)
        if event_type == "agent.run.started":
            self._queries.clear()
            self._zero_streak.clear()
            self._recent_root_failure = ""
        if event_type.endswith(".started") and event_type != "agent.run.started":
            self._recent_root_failure = ""

        findings: list[AnalysisFinding] = []
        execution = _execution(event)
        execution_component = str(execution.get("component", ""))
        primary_failure = _is_failure(event) and execution_component in {
            "model",
            "mcp_tool",
            "external_command",
        }
        if primary_failure:
            attribution = classify_failure_event(event)
            if attribution is not None:
                findings.append(
                    AnalysisFinding("analysis.failure.classified", attribution.to_dict())
                )
                self._recent_root_failure = str(event.get("event_id", ""))
        elif event_type == "agent.run.failed" and not self._recent_root_failure:
            attribution = classify_failure_event(event)
            if attribution is not None:
                findings.append(
                    AnalysisFinding("analysis.failure.classified", attribution.to_dict())
                )
        elif event_type == "agent.run.completed":
            self._recent_root_failure = ""

        if execution_component != "mcp_tool" or event_type.endswith(".started"):
            return tuple(findings)

        operation = _operation(event)
        if operation not in _EVIDENCE_TOOLS:
            return tuple(findings)
        status = str(execution.get("status", ""))
        count = _evidence_count(event) if status == "ok" else None
        current = _QueryObservation(
            event_id=str(event.get("event_id", "")),
            execution_id=str(execution.get("execution_id", "")),
            operation=operation,
            status=status,
            evidence_count=count,
        )
        key = _query_key(event)
        previous = self._queries.get(key)
        if previous is not None:
            if previous.status == "error":
                reason = "retry_after_failure"
                severity = "info"
            elif previous.evidence_count == 0 and count == 0:
                reason = "same_zero_result"
                severity = "warning"
            else:
                reason = "same_arguments_after_success"
                severity = "info"
            findings.append(
                AnalysisFinding(
                    "analysis.signal.detected",
                    {
                        "schema_version": ANALYSIS_SCHEMA_VERSION,
                        "signal_type": "repeated_query",
                        "severity": severity,
                        "summary": "The same MCP operation and arguments were executed again.",
                        "source_event_ids": [previous.event_id, current.event_id],
                        "execution_ids": [previous.execution_id, current.execution_id],
                        "details": {
                            "operation": operation,
                            "reason": reason,
                            "previous_evidence_count": previous.evidence_count,
                            "current_evidence_count": count,
                        },
                    },
                )
            )
        self._queries[key] = current

        if status == "ok" and count == 0:
            self._zero_streak.append(current)
            if len(self._zero_streak) == self.zero_evidence_threshold:
                findings.append(
                    AnalysisFinding(
                        "analysis.signal.detected",
                        {
                            "schema_version": ANALYSIS_SCHEMA_VERSION,
                            "signal_type": "consecutive_zero_evidence",
                            "severity": "warning",
                            "summary": "Consecutive evidence-producing MCP calls returned no evidence.",
                            "source_event_ids": [item.event_id for item in self._zero_streak],
                            "execution_ids": [item.execution_id for item in self._zero_streak],
                            "details": {
                                "count": len(self._zero_streak),
                                "operations": [item.operation for item in self._zero_streak],
                            },
                        },
                    )
                )
        else:
            self._zero_streak.clear()
        return tuple(findings)
