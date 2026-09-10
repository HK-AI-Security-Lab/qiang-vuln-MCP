"""Gateway wrapper that attaches auditable operational recovery advice."""

from __future__ import annotations

import copy
import hashlib
import json
import uuid
from dataclasses import dataclass
from typing import Any, Mapping

from execution_audit import (
    DurableAuditJournal,
    FailureFingerprint,
    RunbookRegistry,
)

from .gateway import ToolDefinition, ToolGateway, ToolGatewayError


_ENVIRONMENT_MARKERS = (
    "timeout",
    "timed out",
    "connection",
    "network",
    "dns",
    "docker",
    "createprocess",
    "logon",
    "sandbox",
    "compiler",
    "toolchain",
)
_NON_RETRYABLE_MARKERS = (
    "1385",
    "logon type",
    "authentication",
    "unauthorized",
    "forbidden",
    "invalid api key",
)


class RecoveryAdvisedToolGatewayError(ToolGatewayError):
    """Transport failure with a structured, non-secret recovery hint."""

    def __init__(self, message: str, recovery_hint: Mapping[str, Any]) -> None:
        super().__init__(message)
        self.recovery_hint = dict(recovery_hint)


@dataclass
class _FailureMemory:
    fingerprint: FailureFingerprint
    count: int
    response: Mapping[str, Any] | None = None
    exception_message: str = ""


def _request_key(name: str, arguments: Mapping[str, Any]) -> str:
    encoded = json.dumps(
        {"name": name, "arguments": dict(arguments)},
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
    )
    return hashlib.sha256(encoded.encode("utf-8")).hexdigest()


def _failure_category(message: str, code: str) -> tuple[str, bool | None]:
    combined = "{} {}".format(code, message).lower()
    if code == "invalid_input":
        return "input_data", False
    if any(marker in combined for marker in _ENVIRONMENT_MARKERS):
        return (
            "environment",
            not any(marker in combined for marker in _NON_RETRYABLE_MARKERS),
        )
    return "component", None


class RecoveryAwareToolGateway:
    """Add exact runbook lookup and bounded identical-failure suppression."""

    def __init__(
        self,
        child: ToolGateway,
        *,
        registry: RunbookRegistry,
        audit_journal: DurableAuditJournal | None = None,
        close_child: bool = False,
        max_retryable_identical_failures: int = 2,
    ) -> None:
        if max_retryable_identical_failures < 1:
            raise ValueError("max_retryable_identical_failures must be positive")
        self.child = child
        self.registry = registry
        self.audit_journal = audit_journal
        self.close_child = close_child
        self.max_retryable_identical_failures = max_retryable_identical_failures
        self._failures: dict[str, _FailureMemory] = {}
        self._last_hint: dict[str, Any] | None = None
        self._observation_trace_id = (
            audit_journal.trace_id if audit_journal is not None else str(uuid.uuid4())
        )

    @property
    def gateway_name(self) -> str:
        return "recovery-aware:{}".format(self.child.gateway_name)

    @property
    def last_recovery_hint(self) -> Mapping[str, Any] | None:
        return None if self._last_hint is None else copy.deepcopy(self._last_hint)

    def list_tools(self) -> tuple[ToolDefinition, ...]:
        return self.child.list_tools()

    def _hint(
        self,
        fingerprint: FailureFingerprint,
        *,
        count: int,
        suppressed: bool,
    ) -> dict[str, Any]:
        match = self.registry.match(fingerprint)
        if match is not None:
            return match.to_hint(
                repeated_failure_count=count,
                retry_suppressed=suppressed,
            )
        return {
            "schema_version": "1.0",
            "matched": False,
            "runbook_id": "",
            "runbook_state": "",
            "recommended_actions": [],
            "forbidden_actions": [],
            "requires_user_approval": False,
            "repeated_failure_count": count,
            "retry_suppressed": suppressed,
            "fingerprint_id": fingerprint.fingerprint_id,
        }

    def _record_lookup(
        self,
        *,
        name: str,
        fingerprint: FailureFingerprint,
        hint: Mapping[str, Any],
        request_key: str,
    ) -> None:
        self._last_hint = dict(hint)
        if self.audit_journal is not None:
            self.audit_journal.append(
                "operational_memory.lookup",
                {
                    "tool": name,
                    "request_key": request_key,
                    "fingerprint": fingerprint.to_dict(),
                    "recovery_hint": dict(hint),
                },
            )

    def _observe_failure(
        self,
        *,
        fingerprint: FailureFingerprint,
        request_key: str,
        count: int,
    ) -> None:
        try:
            self.registry.observe_fingerprint(
                fingerprint,
                source_event_id="gateway:{}:{}:{}".format(
                    self._observation_trace_id, request_key, count
                ),
                trace_id=self._observation_trace_id,
                task_id=(
                    self.audit_journal.task_id
                    if self.audit_journal is not None
                    else self.child.gateway_name
                ),
            )
        except Exception as exc:
            if self.audit_journal is not None:
                self.audit_journal.append(
                    "operational_memory.candidate_observation.failed",
                    {
                        "fingerprint_id": fingerprint.fingerprint_id,
                        "error": {
                            "type": type(exc).__name__,
                            "message": str(exc)[:1000],
                        },
                    },
                )

    @staticmethod
    def _should_suppress(
        memory: _FailureMemory,
        max_retryable_identical_failures: int,
    ) -> bool:
        if memory.fingerprint.retryable is False:
            return memory.count >= 1
        return memory.count >= max_retryable_identical_failures

    def call_tool(
        self,
        name: str,
        arguments: Mapping[str, Any],
    ) -> Mapping[str, Any]:
        key = _request_key(name, arguments)
        previous = self._failures.get(key)
        if previous is not None and self._should_suppress(
            previous, self.max_retryable_identical_failures
        ):
            hint = self._hint(
                previous.fingerprint,
                count=previous.count + 1,
                suppressed=True,
            )
            self._record_lookup(
                name=name,
                fingerprint=previous.fingerprint,
                hint=hint,
                request_key=key,
            )
            if previous.response is not None:
                response = copy.deepcopy(dict(previous.response))
                response["recovery_hint"] = hint
                return response
            raise RecoveryAdvisedToolGatewayError(
                previous.exception_message or "identical failed request was suppressed",
                hint,
            )

        try:
            response = self.child.call_tool(name, arguments)
        except ToolGatewayError as exc:
            message = str(exc)
            category, retryable = _failure_category(message, "")
            fingerprint = FailureFingerprint.create(
                component=str(self.child.metadata(name).get("service", self.child.gateway_name)),
                operation=name,
                message=message,
                category=category,
                error_type=type(exc).__name__,
                retryable=retryable,
            )
            count = 1 if previous is None else previous.count + 1
            self._failures[key] = _FailureMemory(
                fingerprint=fingerprint,
                count=count,
                exception_message=message,
            )
            self._observe_failure(
                fingerprint=fingerprint, request_key=key, count=count
            )
            hint = self._hint(fingerprint, count=count, suppressed=False)
            self._record_lookup(
                name=name,
                fingerprint=fingerprint,
                hint=hint,
                request_key=key,
            )
            raise RecoveryAdvisedToolGatewayError(message, hint) from exc

        value = dict(response)
        if value.get("ok") is not False:
            self._failures.pop(key, None)
            return value

        error = value.get("error")
        error_value = error if isinstance(error, Mapping) else {}
        code = str(error_value.get("code", ""))
        message = str(error_value.get("message", error or "tool returned ok=false"))
        category, retryable = _failure_category(message, code)
        fingerprint = FailureFingerprint.create(
            component=str(self.child.metadata(name).get("service", self.child.gateway_name)),
            operation=name,
            message=message,
            category=category,
            code=code,
            error_type="OperationError",
            retryable=retryable,
        )
        count = 1 if previous is None else previous.count + 1
        self._observe_failure(
            fingerprint=fingerprint, request_key=key, count=count
        )
        hint = self._hint(fingerprint, count=count, suppressed=False)
        value["recovery_hint"] = hint
        self._failures[key] = _FailureMemory(
            fingerprint=fingerprint,
            count=count,
            response=copy.deepcopy(value),
        )
        self._record_lookup(
            name=name,
            fingerprint=fingerprint,
            hint=hint,
            request_key=key,
        )
        return value

    def record_recovery_outcome(
        self,
        runbook_id: str,
        *,
        success: bool,
        trace_id: str,
        source_event_id: str = "",
        notes: str = "",
    ) -> Mapping[str, Any]:
        record = self.registry.record_recovery(
            runbook_id,
            success=success,
            trace_id=trace_id,
            source_event_id=source_event_id,
            notes=notes,
        )
        if self.audit_journal is not None:
            self.audit_journal.append(
                "operational_memory.recovery.recorded",
                {
                    "runbook_id": runbook_id,
                    "success": bool(success),
                    "trace_id": trace_id,
                    "source_event_id": source_event_id,
                },
            )
        return record.to_dict()

    def metadata(self, tool_name: str | None = None) -> Mapping[str, Any]:
        value = dict(self.child.metadata(tool_name))
        value.update(
            {
                "gateway": self.gateway_name,
                "operational_runbook_store": str(self.registry.path),
                "last_recovery_hint": self.last_recovery_hint,
            }
        )
        return value

    def close(self) -> None:
        if self.close_child:
            self.child.close()

    def __enter__(self) -> "RecoveryAwareToolGateway":
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        self.close()
