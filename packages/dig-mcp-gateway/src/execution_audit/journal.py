"""Crash-resilient JSONL audit journal and normalized execution envelopes.

The journal is deliberately model-free.  It records only structured application
inputs, outputs and errors; API credentials and private model reasoning are not
part of this contract.
"""

from __future__ import annotations

import hashlib
import json
import os
import threading
import uuid
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from .analysis import AnalysisFinding, LightweightRealtimeAnalyzer, RealtimeEventAnalyzer


AUDIT_EVENT_SCHEMA_VERSION = "1.0"
EXECUTION_ENVELOPE_SCHEMA_VERSION = "1.0"
MAX_SNAPSHOT_CHARS = 32_000
MAX_STRING_CHARS = 12_000
MAX_COLLECTION_ITEMS = 128
MAX_MAPPING_ITEMS = 128
MAX_DEPTH = 10

_SECRET_KEYS = frozenset(
    {
        "api_key",
        "apikey",
        "authorization",
        "client_secret",
        "password",
        "passwd",
        "refresh_token",
        "access_token",
        "openai_api_key",
    }
)


class AuditJournalError(RuntimeError):
    """A durable audit stream is corrupt or cannot be safely continued."""


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _canonical_json(value: Any) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        allow_nan=False,
        separators=(",", ":"),
        sort_keys=True,
    )


def _secret_key(value: Any) -> bool:
    normalized = str(value).strip().lower().replace("-", "_")
    return normalized in _SECRET_KEYS


def _normalize(value: Any, *, depth: int = 0) -> Any:
    """Return a JSON-safe, secret-filtered representation."""

    if depth > MAX_DEPTH:
        return {"_truncated": True, "reason": "max_depth"}
    if value is None or isinstance(value, (bool, int, float, str)):
        return value
    if isinstance(value, bytes):
        return value.decode("utf-8", errors="replace")
    if isinstance(value, Path):
        return str(value)
    if isinstance(value, Mapping):
        normalized: dict[str, Any] = {}
        for key, item in value.items():
            text_key = str(key)
            normalized[text_key] = (
                "[REDACTED]" if _secret_key(text_key) else _normalize(item, depth=depth + 1)
            )
        return normalized
    if isinstance(value, Sequence) and not isinstance(value, (str, bytes, bytearray)):
        return [_normalize(item, depth=depth + 1) for item in value]
    to_dict = getattr(value, "to_dict", None)
    if callable(to_dict):
        return _normalize(to_dict(), depth=depth + 1)
    return repr(value)


def _bounded(value: Any, *, depth: int = 0) -> tuple[Any, bool]:
    """Bound stored snapshots while preserving a hash of the normalized value."""

    if depth > MAX_DEPTH:
        return {"_truncated": True, "reason": "max_depth"}, True
    if isinstance(value, str):
        if len(value) <= MAX_STRING_CHARS:
            return value, False
        return value[:MAX_STRING_CHARS] + "…", True
    if value is None or isinstance(value, (bool, int, float)):
        return value, False
    if isinstance(value, Mapping):
        output: dict[str, Any] = {}
        truncated = len(value) > MAX_MAPPING_ITEMS
        for index, (key, item) in enumerate(value.items()):
            if index >= MAX_MAPPING_ITEMS:
                break
            child, child_truncated = _bounded(item, depth=depth + 1)
            output[str(key)] = child
            truncated = truncated or child_truncated
        if truncated:
            output["_truncated"] = True
        return output, truncated
    if isinstance(value, list):
        output_list: list[Any] = []
        truncated = len(value) > MAX_COLLECTION_ITEMS
        for item in value[:MAX_COLLECTION_ITEMS]:
            child, child_truncated = _bounded(item, depth=depth + 1)
            output_list.append(child)
            truncated = truncated or child_truncated
        if truncated:
            output_list.append({"_truncated": True})
        return output_list, truncated
    return _bounded(_normalize(value), depth=depth)


def _audited_value(value: Any) -> dict[str, Any]:
    normalized = _normalize(value)
    encoded = _canonical_json(normalized)
    snapshot, truncated = _bounded(normalized)
    snapshot_encoded = _canonical_json(snapshot)
    if len(snapshot_encoded) > MAX_SNAPSHOT_CHARS:
        snapshot = {
            "preview": snapshot_encoded[:MAX_SNAPSHOT_CHARS] + "…",
            "_truncated": True,
        }
        truncated = True
    return {
        "sha256": hashlib.sha256(encoded.encode("utf-8")).hexdigest(),
        "snapshot": snapshot,
        "truncated": truncated,
    }


def audit_digest(value: Any) -> str:
    """Return the canonical digest used by audit snapshots.

    The prefix makes the digest self-describing when it is copied into MCP
    responses or evaluation sidecars.
    """

    return "sha256:" + str(_audited_value(value)["sha256"])


@dataclass(frozen=True)
class ExecutionEnvelope:
    """One normalized model, MCP or external-command execution boundary."""

    component: str
    operation: str
    status: str
    execution_id: str
    started_at: str
    input: Mapping[str, Any]
    ended_at: str = ""
    duration_ms: float | None = None
    output: Mapping[str, Any] | None = None
    error: Mapping[str, Any] | None = None
    metadata: Mapping[str, Any] | None = None
    attempt: int = 1
    request_id: str = ""
    parent_request_id: str | None = None
    agent_run_id: str = ""
    arguments_digest: str = ""
    evidence_refs: tuple[str, ...] = ()
    provenance: tuple[Mapping[str, Any], ...] = ()

    def __post_init__(self) -> None:
        if self.component not in {"agent", "model", "mcp_tool", "external_command"}:
            raise ValueError("unsupported execution-envelope component")
        if self.status not in {"started", "ok", "error"}:
            raise ValueError("unsupported execution-envelope status")
        if not self.operation.strip() or self.attempt < 1:
            raise ValueError("execution envelope requires operation and positive attempt")
        if not self.execution_id:
            raise ValueError("execution envelope requires execution_id")
        if self.request_id and not self.request_id.strip():
            raise ValueError("request_id must be non-empty when provided")
        if self.parent_request_id is not None and not self.parent_request_id.strip():
            raise ValueError("parent_request_id must be non-empty when provided")
        if self.request_id and self.parent_request_id == self.request_id:
            raise ValueError("parent_request_id must differ from request_id")
        if self.agent_run_id and not self.agent_run_id.strip():
            raise ValueError("agent_run_id must be non-empty when provided")
        if len(self.evidence_refs) != len(set(self.evidence_refs)):
            raise ValueError("execution envelope evidence_refs must be unique")

    @classmethod
    def create(
        cls,
        *,
        component: str,
        operation: str,
        status: str,
        input_value: Any,
        started_at: str,
        ended_at: str = "",
        duration_ms: float | None = None,
        output_value: Any = None,
        error: BaseException | Mapping[str, Any] | None = None,
        metadata: Mapping[str, Any] | None = None,
        attempt: int = 1,
        request_id: str = "",
        parent_request_id: str | None = None,
        agent_run_id: str = "",
        arguments_digest: str = "",
        evidence_refs: Sequence[str] = (),
        provenance: Sequence[Mapping[str, Any]] = (),
    ) -> "ExecutionEnvelope":
        error_value: Mapping[str, Any] | None
        if isinstance(error, BaseException):
            error_value = {
                "type": type(error).__name__,
                "message": str(error)[:MAX_STRING_CHARS],
            }
        elif isinstance(error, Mapping):
            error_value = _normalize(error)
        else:
            error_value = None
        audited_input = _audited_value(input_value)
        execution_id = "exec_" + hashlib.sha256(
            _canonical_json(
                {
                    "component": component,
                    "operation": operation,
                    "started_at": started_at,
                    "attempt": attempt,
                    "input_sha256": audited_input["sha256"],
                }
            ).encode("utf-8")
        ).hexdigest()[:32]
        return cls(
            component=component,
            operation=operation,
            status=status,
            execution_id=execution_id,
            started_at=started_at,
            ended_at=ended_at,
            duration_ms=duration_ms,
            attempt=attempt,
            input=audited_input,
            output=None if status == "started" else _audited_value(output_value),
            error=error_value,
            metadata=None if metadata is None else _normalize(metadata),
            request_id=str(request_id),
            parent_request_id=(
                None if parent_request_id is None else str(parent_request_id)
            ),
            agent_run_id=str(agent_run_id),
            arguments_digest=str(arguments_digest),
            evidence_refs=tuple(str(item) for item in evidence_refs),
            provenance=tuple(_normalize(item) for item in provenance),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": EXECUTION_ENVELOPE_SCHEMA_VERSION,
            "component": self.component,
            "operation": self.operation,
            "status": self.status,
            "execution_id": self.execution_id,
            "request_id": self.request_id or None,
            "parent_request_id": self.parent_request_id,
            "agent_run_id": self.agent_run_id or None,
            "arguments_digest": self.arguments_digest or None,
            "evidence_refs": list(self.evidence_refs),
            "provenance": [dict(item) for item in self.provenance],
            "attempt": self.attempt,
            "started_at": self.started_at,
            "ended_at": self.ended_at,
            "duration_ms": self.duration_ms,
            "input": dict(self.input),
            "output": None if self.output is None else dict(self.output),
            "error": None if self.error is None else dict(self.error),
            "metadata": None if self.metadata is None else dict(self.metadata),
        }


def _event_hash(event: Mapping[str, Any]) -> str:
    unsigned = {key: value for key, value in event.items() if key != "event_hash"}
    return hashlib.sha256(_canonical_json(unsigned).encode("utf-8")).hexdigest()


def _parse_and_verify(data: bytes) -> tuple[list[dict[str, Any]], int]:
    """Return valid events and an invalid partial-tail byte count."""

    if not data:
        return [], 0
    lines = data.splitlines(keepends=True)
    events: list[dict[str, Any]] = []
    previous = ""
    consumed = 0
    for index, raw_line in enumerate(lines):
        has_newline = raw_line.endswith((b"\n", b"\r"))
        stripped = raw_line.strip()
        if not stripped:
            consumed += len(raw_line)
            continue
        try:
            event = json.loads(stripped.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            if index == len(lines) - 1 and not has_newline:
                return events, len(data) - consumed
            raise AuditJournalError("audit journal contains invalid JSON") from exc
        if not isinstance(event, dict):
            raise AuditJournalError("audit journal event must be an object")
        if event.get("schema_version") != AUDIT_EVENT_SCHEMA_VERSION:
            raise AuditJournalError("unsupported audit event schema")
        if event.get("sequence") != len(events):
            raise AuditJournalError("audit journal sequence is not contiguous")
        if event.get("previous_event_hash") != previous:
            raise AuditJournalError("audit journal hash chain is broken")
        actual = _event_hash(event)
        if event.get("event_hash") != actual:
            raise AuditJournalError("audit journal event hash mismatch")
        previous = actual
        events.append(event)
        consumed += len(raw_line)
    return events, 0

def read_event_journal(path: str | Path) -> list[dict[str, Any]]:
    journal_path = Path(path)
    if not journal_path.exists():
        return []
    try:
        events, invalid_tail = _parse_and_verify(journal_path.read_bytes())
    except OSError as exc:
        raise AuditJournalError("failed to read audit journal") from exc
    if invalid_tail:
        raise AuditJournalError("audit journal has an incomplete final event")
    return events


def verify_event_journal(path: str | Path) -> bool:
    if not Path(path).is_file():
        return False
    try:
        read_event_journal(path)
    except (AuditJournalError, OSError, ValueError):
        return False
    return True


class DurableAuditJournal:
    """Append-only event journal; every append is flushed and fsynced."""

    def __init__(
        self,
        path: str | Path,
        *,
        task_id: str,
        trace_id: str | None = None,
        enable_realtime_analysis: bool = True,
        analyzers: Sequence[RealtimeEventAnalyzer] | None = None,
    ) -> None:
        if not task_id.strip():
            raise ValueError("audit journal requires task_id")
        self.path = Path(path)
        self.task_id = task_id
        self.trace_id = trace_id or str(uuid.uuid4())
        self._lock = threading.Lock()
        self._transaction_lock = threading.Lock()
        self._analyzers = (
            list(analyzers)
            if analyzers is not None
            else ([LightweightRealtimeAnalyzer()] if enable_realtime_analysis else [])
        )
        self.path.parent.mkdir(parents=True, exist_ok=True)
        recovered_bytes, existing_events = self._load_state_and_repair_partial_tail()
        for existing_event in existing_events:
            for analyzer in self._analyzers:
                try:
                    analyzer.observe(existing_event)
                except Exception:
                    pass
        if recovered_bytes:
            self.append(
                "audit.journal.recovered",
                {"discarded_incomplete_tail_bytes": recovered_bytes},
            )

    def _load_state_and_repair_partial_tail(
        self,
    ) -> tuple[int, list[dict[str, Any]]]:
        data = self.path.read_bytes() if self.path.exists() else b""
        events, invalid_tail = _parse_and_verify(data)
        if events and any(event.get("task_id") != self.task_id for event in events):
            raise AuditJournalError("audit journal task_id mismatch")
        if invalid_tail:
            valid_size = len(data) - invalid_tail
            try:
                with self.path.open("r+b") as handle:
                    handle.truncate(valid_size)
                    handle.flush()
                    os.fsync(handle.fileno())
            except OSError as exc:
                raise AuditJournalError("failed to repair incomplete audit tail") from exc
        elif data and not data.endswith((b"\n", b"\r")):
            try:
                with self.path.open("ab") as handle:
                    handle.write(b"\n")
                    handle.flush()
                    os.fsync(handle.fileno())
            except OSError as exc:
                raise AuditJournalError("failed to terminate final audit event") from exc
        self._sequence = len(events)
        self._previous_hash = str(events[-1]["event_hash"]) if events else ""
        return invalid_tail, events

    def _append_one(
        self,
        event_type: str,
        payload: Mapping[str, Any] | None = None,
        *,
        envelope: ExecutionEnvelope | None = None,
    ) -> dict[str, Any]:
        if not event_type.strip():
            raise ValueError("audit event requires event_type")
        with self._lock:
            event: dict[str, Any] = {
                "schema_version": AUDIT_EVENT_SCHEMA_VERSION,
                "event_id": str(uuid.uuid4()),
                "trace_id": self.trace_id,
                "task_id": self.task_id,
                "sequence": self._sequence,
                "event_type": event_type,
                "recorded_at": _utc_now(),
                "previous_event_hash": self._previous_hash,
                "payload": _bounded(_normalize(dict(payload or {})))[0],
                "execution": None if envelope is None else envelope.to_dict(),
            }
            event["event_hash"] = _event_hash(event)
            encoded = (_canonical_json(event) + "\n").encode("utf-8")
            try:
                with self.path.open("ab") as handle:
                    handle.write(encoded)
                    handle.flush()
                    os.fsync(handle.fileno())
            except OSError as exc:
                raise AuditJournalError("failed to durably append audit event") from exc
            self._sequence += 1
            self._previous_hash = str(event["event_hash"])
            return event

    def append(
        self,
        event_type: str,
        payload: Mapping[str, Any] | None = None,
        *,
        envelope: ExecutionEnvelope | None = None,
    ) -> dict[str, Any]:
        with self._transaction_lock:
            event = self._append_one(event_type, payload, envelope=envelope)
            for analyzer in self._analyzers:
                try:
                    findings = analyzer.observe(event)
                except Exception as exc:
                    self._append_one(
                        "analysis.runtime.failed",
                        {
                            "analyzer": type(analyzer).__name__,
                            "error": {"type": type(exc).__name__, "message": str(exc)},
                            "source_event_ids": [event["event_id"]],
                        },
                    )
                    continue
                for finding in findings:
                    if not isinstance(finding, AnalysisFinding):
                        self._append_one(
                            "analysis.runtime.failed",
                            {
                                "analyzer": type(analyzer).__name__,
                                "error": {
                                    "type": "InvalidFinding",
                                    "message": "analyzer returned an invalid finding",
                                },
                                "source_event_ids": [event["event_id"]],
                            },
                        )
                        continue
                    self._append_one(finding.event_type, finding.payload)
            return event
