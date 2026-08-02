"""Server-bound MCP client used exclusively by Harness workers."""

from __future__ import annotations

import time
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Optional

from .contracts import EvidenceReference, McpCallIntent, require_supported_schema, stable_hash
from .sanitize import sanitize_agent_visible


@dataclass(frozen=True)
class McpCallRecord:
    operation_id: str
    tool_name: str
    arguments_hash: str
    arguments: dict[str, Any]
    snapshot_hash: str
    run_snapshot_hash: str
    error: Optional[dict[str, str]]
    latency_ms: int
    consumed_budget: bool
    retrieved: tuple[EvidenceReference, ...] = ()
    exposed: tuple[EvidenceReference, ...] = ()
    evidence: tuple[EvidenceReference, ...] = ()

    def to_trace_summary(self) -> dict[str, Any]:
        return {
            "name": self.tool_name,
            "operation_id": self.operation_id,
            "arguments_hash": self.arguments_hash,
            "arguments": dict(self.arguments),
            "snapshot_hash": self.snapshot_hash,
            "run_snapshot_hash": self.run_snapshot_hash,
            "error_code": None if self.error is None else self.error.get("code"),
            "retrieved_refs": [item.to_dict() for item in self.retrieved],
            "exposed_refs": [item.to_dict() for item in self.exposed],
            "evidence_refs": [item.to_dict() for item in self.evidence],
        }


class McpCallInterrupted(RuntimeError):
    """Raised only by an injected crash hook after the remote call began."""


class ExternalCallTimeout(TimeoutError):
    """The Harness deadline expired while an external call was in flight."""


class HarnessMcpClient:
    """Binds all worker calls to one registered, server-issued capability."""

    def __init__(
        self,
        call_tool: Callable[[str, Mapping[str, Any], Any], Mapping[str, Any]],
        capability_context: Any,
        *,
        clock: Callable[[], float] = time.monotonic,
        failure_hook: Optional[Callable[[str], None]] = None,
    ) -> None:
        if not callable(call_tool):
            raise TypeError("call_tool must be callable")
        if not getattr(capability_context, "run_id", None) or not getattr(
            capability_context, "condition_id", None
        ):
            raise ValueError("a server-issued capability context is required")
        self._call_tool = call_tool
        self._capability_context = capability_context
        self._clock = clock
        self._remaining_budget: Optional[int] = None
        self._records: list[McpCallRecord] = []
        self._expected_snapshot_hash = ""
        self._intent_handler: Optional[Callable[[McpCallIntent], None]] = None
        self._record_handler: Optional[Callable[[McpCallRecord], None]] = None
        self._external_call: Optional[Callable[[str, Callable[[], Any]], Any]] = None
        self._failure_hook = failure_hook

    @classmethod
    def bind(
        cls,
        server: Any,
        capability_context: Any,
        *,
        clock: Callable[[], float] = time.monotonic,
        failure_hook: Optional[Callable[[str], None]] = None,
    ) -> "HarnessMcpClient":
        """Construct from an MCP service without exposing it to workers."""

        call_tool = getattr(server, "call_tool", None)
        if not callable(call_tool):
            raise TypeError("server must expose call_tool")
        return cls(call_tool, capability_context, clock=clock, failure_hook=failure_hook)

    def set_remaining_tool_budget(self, remaining: int) -> None:
        if not isinstance(remaining, int) or isinstance(remaining, bool) or remaining < 0:
            raise ValueError("remaining tool budget must be a non-negative integer")
        self._remaining_budget = remaining

    def configure_run(
        self,
        *,
        expected_snapshot_hash: str,
        intent_handler: Optional[Callable[[McpCallIntent], None]],
        record_handler: Optional[Callable[[McpCallRecord], None]],
        external_call: Optional[Callable[[str, Callable[[], Any]], Any]] = None,
    ) -> None:
        if not isinstance(expected_snapshot_hash, str):
            raise ValueError("expected_snapshot_hash must be a string")
        self._expected_snapshot_hash = expected_snapshot_hash
        self._intent_handler = intent_handler
        self._record_handler = record_handler
        self._external_call = external_call

    def is_bound_to(self, *, run_id: str, condition_id: str) -> bool:
        """Let the runner reject cross-run or cross-condition capability reuse."""

        return (
            self._capability_context.run_id == run_id
            and self._capability_context.condition_id == condition_id
        )

    def call(
        self,
        tool_name: str,
        arguments: Mapping[str, Any],
        *,
        operation_id: str | None = None,
    ) -> dict[str, Any]:
        """Call one MCP tool, enforcing the Harness-side hard budget first."""

        if not isinstance(tool_name, str) or not tool_name:
            raise ValueError("tool_name must be non-empty")
        safe_arguments = sanitize_agent_visible(dict(arguments))
        if not isinstance(safe_arguments, dict):
            raise ValueError("tool arguments must be an object")
        stable_operation_id = operation_id or "{}.{}".format(tool_name, stable_hash(safe_arguments)[:16])
        started = self._clock()
        if self._remaining_budget is not None and self._remaining_budget < 1:
            response = self._error_response("budget_exceeded", "Harness tool budget is exhausted")
            record = self._record(
                stable_operation_id,
                tool_name,
                safe_arguments,
                response,
                started,
                consumed_budget=False,
            )
            self._handle_record(record)
            return response
        intent = McpCallIntent(
            operation_id=stable_operation_id,
            tool_name=tool_name,
            arguments_hash=stable_hash(safe_arguments),
            phase=stable_operation_id.split(".", 1)[0].upper(),
        )
        if self._intent_handler is not None:
            self._intent_handler(intent)
        try:
            call = lambda: self._call_tool(tool_name, safe_arguments, self._capability_context)
            raw_response = (
                self._external_call("mcp.{}".format(tool_name), call)
                if self._external_call is not None
                else call()
            )
        except ExternalCallTimeout:
            response = self._error_response(
                "time_budget_exhausted",
                "MCP call timed out; completion outcome is unknown",
            )
        except Exception:
            response = self._error_response("provider_failure", "MCP tool call failed")
        else:
            if self._failure_hook is not None:
                try:
                    self._failure_hook("after_remote_call_before_result")
                except Exception as exc:
                    raise McpCallInterrupted(str(exc)) from exc
            response = self._validated_envelope(raw_response)
            if self._remaining_budget is not None:
                self._remaining_budget -= 1
        record = self._record(
            stable_operation_id,
            tool_name,
            safe_arguments,
            response,
            started,
            consumed_budget=True,
        )
        self._handle_record(record)
        return response

    def drain_records(self) -> list[McpCallRecord]:
        records, self._records = self._records, []
        return records

    def pending_evidence(self) -> tuple[EvidenceReference, ...]:
        """Expose immutable response-derived refs to the current worker only."""

        return self._pending_references("evidence")

    def pending_retrieval(self) -> tuple[EvidenceReference, ...]:
        return self._pending_references("retrieved")

    def pending_exposure(self) -> tuple[EvidenceReference, ...]:
        return self._pending_references("exposed")

    def _pending_references(self, field_name: str) -> tuple[EvidenceReference, ...]:
        references: list[EvidenceReference] = []
        seen: set[str] = set()
        for record in self._records:
            for reference in getattr(record, field_name):
                if reference.ref not in seen:
                    seen.add(reference.ref)
                    references.append(reference)
        return tuple(references)

    @staticmethod
    def _error_response(code: str, message: str) -> dict[str, Any]:
        return {
            "request_id": "harness-policy",
            "schema_version": "1.0",
            "snapshot_hash": "",
            "error": {"code": code, "message": message},
        }

    def _record(
        self,
        operation_id: str,
        tool_name: str,
        arguments: Mapping[str, Any],
        response: Mapping[str, Any],
        started: float,
        *,
        consumed_budget: bool,
    ) -> McpCallRecord:
        raw_error = response.get("error")
        error = (
            {"code": str(raw_error.get("code", "internal_error")), "message": str(raw_error.get("message", ""))}
            if isinstance(raw_error, Mapping)
            else None
        )
        elapsed = max(0.0, self._clock() - started)
        retrieved: tuple[EvidenceReference, ...] = ()
        exposed: tuple[EvidenceReference, ...] = ()
        evidence: tuple[EvidenceReference, ...] = ()
        if error is None:
            retrieved, exposed, evidence = self._references_from_response(response)
        record = McpCallRecord(
            operation_id=operation_id,
            tool_name=tool_name,
            arguments_hash=stable_hash(arguments),
            arguments=dict(arguments),
            snapshot_hash=str(response.get("snapshot_hash", "")),
            run_snapshot_hash=str(response.get("run_snapshot_hash", "")),
            error=error,
            latency_ms=int(elapsed * 1000),
            consumed_budget=consumed_budget,
            retrieved=retrieved,
            exposed=exposed,
            evidence=evidence,
        )
        self._records.append(record)
        return record

    def _handle_record(self, record: McpCallRecord) -> None:
        if self._record_handler is not None:
            self._record_handler(record)

    def _validated_envelope(self, raw_response: Any) -> dict[str, Any]:
        if not isinstance(raw_response, Mapping):
            return self._error_response("mcp_envelope_invalid", "MCP response must be an object")
        response = dict(raw_response)
        try:
            require_supported_schema(str(response.get("schema_version", "")))
            request_id = response.get("request_id")
            snapshot_hash = response.get("snapshot_hash")
            run_snapshot_hash = response.get("run_snapshot_hash")
            has_result = "result" in response
            has_error = "error" in response
            if (
                not isinstance(request_id, str)
                or not request_id.strip()
                or not isinstance(snapshot_hash, str)
                or not snapshot_hash
                or has_result == has_error
                or (has_result and (not isinstance(run_snapshot_hash, str) or not run_snapshot_hash))
            ):
                raise ValueError("invalid MCP envelope")
            if has_error and not isinstance(response["error"], Mapping):
                raise ValueError("MCP error must be an object")
        except (TypeError, ValueError):
            return self._error_response("mcp_envelope_invalid", "MCP envelope validation failed")
        if (
            has_result
            and self._expected_snapshot_hash
            and run_snapshot_hash != self._expected_snapshot_hash
        ):
            return {
                "request_id": request_id,
                "schema_version": response["schema_version"],
                "snapshot_hash": snapshot_hash,
                "run_snapshot_hash": run_snapshot_hash,
                "error": {
                    "code": "snapshot_mismatch",
                    "message": "MCP response does not match the run snapshot",
                },
            }
        if not self._expected_snapshot_hash:
            self._expected_snapshot_hash = run_snapshot_hash
        return response

    @staticmethod
    def _references_from_response(
        response: Mapping[str, Any],
    ) -> tuple[
        tuple[EvidenceReference, ...],
        tuple[EvidenceReference, ...],
        tuple[EvidenceReference, ...],
    ]:
        """Separate ranked candidates, exposed cards, and citable evidence."""

        result = response.get("result")
        snapshot_hash = response.get("snapshot_hash")
        if not isinstance(result, Mapping) or not isinstance(snapshot_hash, str) or not snapshot_hash:
            return (), (), ()
        retrieved: list[EvidenceReference] = []
        exposed: list[EvidenceReference] = []
        evidence: list[EvidenceReference] = []
        seen: dict[int, set[str]] = {
            id(retrieved): set(),
            id(exposed): set(),
            id(evidence): set(),
        }

        def add(
            target: list[EvidenceReference],
            ref: str,
            kind: str,
            snapshot: Any,
        ) -> None:
            if not isinstance(snapshot, str) or not snapshot:
                return
            reference = EvidenceReference(ref=ref, kind=kind, snapshot_hash=snapshot)
            target_seen = seen[id(target)]
            if reference.ref not in target_seen:
                target_seen.add(reference.ref)
                target.append(reference)

        def add_card(
            target: list[EvidenceReference],
            value: Any,
            inherited_snapshot: str,
        ) -> None:
            if not isinstance(value, Mapping):
                return
            current_snapshot = value.get("snapshot_hash", inherited_snapshot)
            card_id = value.get("card_id")
            if (
                isinstance(current_snapshot, str)
                and current_snapshot
                and isinstance(card_id, str)
                and card_id
            ):
                add(
                    target,
                    "knowledge:{}:{}".format(current_snapshot, card_id),
                    "knowledge",
                    current_snapshot,
                )

        decisions = result.get("gated_decisions")
        cards = result.get("cards")
        card = result.get("card")
        if isinstance(decisions, list):
            for decision in decisions:
                add_card(retrieved, decision, snapshot_hash)
        elif isinstance(cards, list):
            for item in cards:
                add_card(retrieved, item, snapshot_hash)
        elif isinstance(card, Mapping):
            add_card(retrieved, card, snapshot_hash)
        if isinstance(cards, list):
            for item in cards:
                add_card(exposed, item, snapshot_hash)
        elif isinstance(card, Mapping):
            add_card(exposed, card, snapshot_hash)

        def visit(
            value: Any,
            inherited_snapshot: str,
            *,
            is_knowledge_card: bool = False,
        ) -> None:
            if isinstance(value, Mapping):
                current_snapshot = value.get("snapshot_hash", inherited_snapshot)
                if is_knowledge_card:
                    add_card(evidence, value, inherited_snapshot)
                entity_id = value.get("entity_id")
                if isinstance(entity_id, str) and entity_id:
                    add(
                        evidence,
                        "entity:{}:{}".format(current_snapshot, entity_id),
                        "entity",
                        current_snapshot,
                    )
                provenance = value.get("provenance")
                if isinstance(provenance, Mapping):
                    provenance_snapshot = provenance.get("snapshot_hash", current_snapshot)
                    path = provenance.get("path")
                    if isinstance(path, str) and path:
                        add(
                            evidence,
                            "source:{}:{}".format(provenance_snapshot, path),
                            "source_path",
                            provenance_snapshot,
                        )
                source_refs = value.get("source_refs")
                if isinstance(source_refs, list):
                    for source_ref in source_refs:
                        if not isinstance(source_ref, Mapping):
                            continue
                        reference_snapshot = source_ref.get("snapshot_hash", current_snapshot)
                        block_id = source_ref.get("block_id")
                        if isinstance(block_id, str) and block_id:
                            add(
                                evidence,
                                "source:{}:{}".format(reference_snapshot, block_id),
                                "knowledge_source" if is_knowledge_card else "source_ref",
                                reference_snapshot,
                            )
                for key, nested in value.items():
                    if key == "gated_decisions":
                        continue
                    if key == "cards" and isinstance(nested, list):
                        for item in nested:
                            visit(item, current_snapshot, is_knowledge_card=True)
                    elif key == "card" and isinstance(nested, Mapping):
                        visit(nested, current_snapshot, is_knowledge_card=True)
                    else:
                        visit(
                            nested,
                            current_snapshot,
                            is_knowledge_card=is_knowledge_card,
                        )
            elif isinstance(value, list):
                for nested in value:
                    visit(
                        nested,
                        inherited_snapshot,
                        is_knowledge_card=is_knowledge_card,
                    )

        visit(result, snapshot_hash)
        return tuple(retrieved), tuple(exposed), tuple(evidence)

    @staticmethod
    def _evidence_from_response(
        response: Mapping[str, Any],
    ) -> tuple[EvidenceReference, ...]:
        """Backward-compatible access to citable response references."""

        return HarnessMcpClient._references_from_response(response)[2]

