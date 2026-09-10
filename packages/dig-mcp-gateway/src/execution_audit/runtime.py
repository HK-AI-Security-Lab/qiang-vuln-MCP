"""Small synchronous wrappers for audited execution boundaries."""

from __future__ import annotations

import json
import re
import uuid
from collections.abc import Callable, Mapping, Sequence
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from time import perf_counter
from typing import Any, TypeVar, cast

from .journal import DurableAuditJournal, ExecutionEnvelope, audit_digest


T = TypeVar("T")
MCP_OBSERVABILITY_SCHEMA_VERSION = "1.0"
MCP_OUTCOME_STATUSES = frozenset(
    {"ok", "invalid_request", "budget_exhausted", "backend_error", "partial"}
)
_USE_INPUT_VALUE = object()


def _correlation_id(value: str | None, *, prefix: str) -> str:
    if value is None:
        return prefix + uuid.uuid4().hex
    if not isinstance(value, str) or not value.strip() or len(value) > 256:
        raise ValueError("request correlation IDs must be bounded non-empty text")
    return value


def _outcome_status(output: Mapping[str, Any]) -> str:
    explicit = output.get("status")
    if isinstance(explicit, str) and explicit in MCP_OUTCOME_STATUSES:
        return explicit
    if output.get("ok") is not False:
        return "ok"
    error = output.get("error")
    code = error.get("code") if isinstance(error, Mapping) else ""
    message = str(error.get("message", "")) if isinstance(error, Mapping) else ""
    if code == "invalid_input":
        normalized = message.lower()
        if "budget" in normalized and "exhaust" in normalized:
            return "budget_exhausted"
        return "invalid_request"
    return "backend_error"


def _evidence_observability(
    output: Mapping[str, Any], *, operation: str
) -> tuple[list[str], list[dict[str, Any]]]:
    """Collect stable evidence IDs and group their source provenance."""

    evidence_refs: list[str] = []
    seen_refs: set[str] = set()
    provenance_by_source: dict[str, dict[str, Any]] = {}

    def add_provenance(evidence_ref: str, source: Mapping[str, Any]) -> None:
        try:
            identity = json.dumps(
                source,
                ensure_ascii=False,
                allow_nan=False,
                separators=(",", ":"),
                sort_keys=True,
            )
        except (TypeError, ValueError):
            identity = repr(dict(source))
        record = provenance_by_source.setdefault(
            identity,
            {"evidence_refs": [], "source": dict(source)},
        )
        refs = record["evidence_refs"]
        if evidence_ref and evidence_ref not in refs:
            refs.append(evidence_ref)

    def walk(value: Any, *, depth: int = 0) -> None:
        if depth > 12:
            return
        if isinstance(value, Mapping):
            evidence_id = value.get("evidence_id")
            is_new_evidence = (
                isinstance(evidence_id, str)
                and bool(evidence_id.strip())
                and evidence_id not in seen_refs
            )
            if is_new_evidence:
                seen_refs.add(evidence_id)
                evidence_refs.append(evidence_id)
                source = value.get("provenance")
                if isinstance(source, Mapping):
                    add_provenance(evidence_id, source)
            for key, item in value.items():
                if key != "provenance":
                    walk(item, depth=depth + 1)
            return
        if isinstance(value, Sequence) and not isinstance(
            value, (str, bytes, bytearray)
        ):
            for item in value:
                walk(item, depth=depth + 1)

    result = output.get("result")
    walk(result)
    if operation == "get_index_manifest" and isinstance(result, Mapping):
        add_provenance("", result)
    return evidence_refs, list(provenance_by_source.values())


def _decorate_mcp_output(
    output: Mapping[str, Any],
    *,
    operation: str,
    request_id: str,
    parent_request_id: str | None,
    agent_run_id: str,
    arguments_digest: str,
    duration_ms: float,
) -> dict[str, Any]:
    evidence_refs, provenance = _evidence_observability(output, operation=operation)
    value = dict(output)
    value.update(
        {
            "schema_version": MCP_OBSERVABILITY_SCHEMA_VERSION,
            "request_id": request_id,
            "parent_request_id": parent_request_id,
            "agent_run_id": agent_run_id or str(output.get("run_id") or ""),
            "operation": operation,
            "arguments_digest": arguments_digest,
            "status": _outcome_status(output),
            "evidence_refs": evidence_refs,
            "provenance": provenance,
            "duration_ms": duration_ms,
        }
    )
    return value


def default_audit_path(prefix: str, run_id: str) -> Path:
    """Return a readable collision-resistant path without trusting run_id as a path."""

    slug = re.sub(r"[^A-Za-z0-9._-]+", "-", run_id).strip(".-_") or "run"
    identity = sha256(run_id.encode("utf-8")).hexdigest()[:8]
    return Path(".artifacts/mcp-audit") / "{}-{}-{}.jsonl".format(
        prefix, slug[:48], identity
    )


def audit_execution(
    *,
    journal: DurableAuditJournal | None,
    component: str,
    operation: str,
    input_value: Any,
    invoke: Callable[[], T],
    event_prefix: str,
    metadata: Mapping[str, Any] | None = None,
    request_id: str | None = None,
    parent_request_id: str | None = None,
    agent_run_id: str = "",
    arguments_value: Any = _USE_INPUT_VALUE,
    include_mcp_observability: bool = False,
) -> T:
    """Invoke one operation and synchronously journal its start and outcome."""

    if journal is None and not include_mcp_observability:
        return invoke()
    call_request_id = _correlation_id(request_id, prefix="req_")
    parent_id = (
        None
        if parent_request_id is None
        else _correlation_id(parent_request_id, prefix="req_")
    )
    if call_request_id == parent_id:
        raise ValueError("parent_request_id must differ from request_id")
    if not isinstance(agent_run_id, str) or len(agent_run_id) > 512:
        raise ValueError("agent_run_id must be bounded text")
    digest_source = input_value if arguments_value is _USE_INPUT_VALUE else arguments_value
    arguments_digest = audit_digest(digest_source)
    started_at = datetime.now(timezone.utc).isoformat()
    started = perf_counter()
    if journal is not None:
        journal.append(
            "{}.started".format(event_prefix),
            {
                "operation": operation,
                "request_id": call_request_id,
                "parent_request_id": parent_id,
                "agent_run_id": agent_run_id,
                "status": "started",
            },
            envelope=ExecutionEnvelope.create(
                component=component,
                operation=operation,
                status="started",
                input_value=input_value,
                started_at=started_at,
                metadata=metadata,
                request_id=call_request_id,
                parent_request_id=parent_id,
                agent_run_id=agent_run_id,
                arguments_digest=arguments_digest,
            ),
        )
    try:
        output = invoke()
    except Exception as exc:
        duration_ms = round((perf_counter() - started) * 1000, 3)
        if journal is not None:
            journal.append(
                "{}.failed".format(event_prefix),
                {
                    "operation": operation,
                    "request_id": call_request_id,
                    "parent_request_id": parent_id,
                    "agent_run_id": agent_run_id,
                    "status": "backend_error",
                    "duration_ms": duration_ms,
                },
                envelope=ExecutionEnvelope.create(
                    component=component,
                    operation=operation,
                    status="error",
                    input_value=input_value,
                    output_value=None,
                    error=exc,
                    started_at=started_at,
                    ended_at=datetime.now(timezone.utc).isoformat(),
                    duration_ms=duration_ms,
                    metadata=metadata,
                    request_id=call_request_id,
                    parent_request_id=parent_id,
                    agent_run_id=agent_run_id,
                    arguments_digest=arguments_digest,
                ),
            )
        raise
    duration_ms = round((perf_counter() - started) * 1000, 3)
    if include_mcp_observability and isinstance(output, Mapping):
        output = cast(
            T,
            _decorate_mcp_output(
                output,
                operation=operation,
                request_id=call_request_id,
                parent_request_id=parent_id,
                agent_run_id=agent_run_id,
                arguments_digest=arguments_digest,
                duration_ms=duration_ms,
            ),
        )
    domain_ok = not (isinstance(output, Mapping) and output.get("ok") is False)
    domain_error = output.get("error") if isinstance(output, Mapping) else None
    outcome_status = (
        _outcome_status(output) if isinstance(output, Mapping) else "ok"
    )
    evidence_refs: Sequence[str] = ()
    provenance: Sequence[Mapping[str, Any]] = ()
    if isinstance(output, Mapping):
        raw_refs = output.get("evidence_refs")
        raw_provenance = output.get("provenance")
        if isinstance(raw_refs, Sequence) and not isinstance(raw_refs, (str, bytes)):
            evidence_refs = [str(item) for item in raw_refs]
        if isinstance(raw_provenance, Sequence) and not isinstance(
            raw_provenance, (str, bytes)
        ):
            provenance = [item for item in raw_provenance if isinstance(item, Mapping)]
    if journal is not None:
        journal.append(
            "{}.completed".format(event_prefix)
            if domain_ok
            else "{}.failed".format(event_prefix),
            {
                "operation": operation,
                "ok": domain_ok,
                "request_id": call_request_id,
                "parent_request_id": parent_id,
                "agent_run_id": agent_run_id,
                "status": outcome_status,
                "duration_ms": duration_ms,
                "evidence_refs": list(evidence_refs),
            },
            envelope=ExecutionEnvelope.create(
                component=component,
                operation=operation,
                status="ok" if domain_ok else "error",
                input_value=input_value,
                output_value=output,
                error=(
                    None
                    if domain_ok
                    else {
                        "type": "OperationError",
                        "message": str(domain_error or "ok=false"),
                    }
                ),
                started_at=started_at,
                ended_at=datetime.now(timezone.utc).isoformat(),
                duration_ms=duration_ms,
                metadata=metadata,
                request_id=call_request_id,
                parent_request_id=parent_id,
                agent_run_id=agent_run_id,
                arguments_digest=arguments_digest,
                evidence_refs=evidence_refs,
                provenance=provenance,
            ),
        )
    return output
