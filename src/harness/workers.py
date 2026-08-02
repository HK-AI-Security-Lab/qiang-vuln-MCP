"""Fixed Triage, Analyzer, and Verifier workers with MCP-only access."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Callable, Mapping, Protocol

from .contracts import (
    AgentState,
    EvidenceReference,
    ExecutionBudget,
    ProviderExecutionResult,
    ProviderUsage,
)
from .mcp_client import HarnessMcpClient
from .sanitize import AgentOutputError, sanitize_agent_output, sanitize_agent_visible


class LlmBackend(Protocol):
    """Reserved replacement boundary for a real model backend."""

    def generate(
        self, stage: str, message: dict[str, Any], execution: ExecutionBudget
    ) -> ProviderExecutionResult:
        """Forward ``execution.max_tokens`` and return adapter-attested usage."""
        ...


class EvidenceProvenanceError(ValueError):
    """An Agent cited a ref that did not originate from a successful MCP call."""


class ProviderUsageError(ValueError):
    """A backend did not return a ProviderExecutionResult boundary object."""


@dataclass(frozen=True)
class WorkerOutcome:
    stage: str
    payload: dict[str, Any]
    responses: tuple[dict[str, Any], ...] = ()
    execution_budget: ExecutionBudget | None = None
    provider_usage: ProviderUsage | None = None

    @property
    def error(self) -> dict[str, str] | None:
        for response in self.responses:
            value = response.get("error")
            if isinstance(value, Mapping):
                return {
                    "code": str(value.get("code", "internal_error")),
                    "message": str(value.get("message", "")),
                }
        return None


class _McpOnlyWorker:
    """Common worker behavior. It owns a client, never a service or filesystem."""

    stage = ""

    def __init__(
        self,
        client: HarnessMcpClient,
        backend: LlmBackend,
        *,
        execute_external: Callable[[str, Callable[[], Any]], Any] | None = None,
        execution_budget: Callable[[], ExecutionBudget] | None = None,
    ) -> None:
        if not isinstance(client, HarnessMcpClient):
            raise TypeError("workers require a HarnessMcpClient")
        self._client = client
        self._backend = backend
        self._execute_external = execute_external
        self._execution_budget = execution_budget
        self._last_execution_budget: ExecutionBudget | None = None

    @staticmethod
    def _source_request(task: Mapping[str, Any]) -> tuple[str, dict[str, Any]]:
        focus = str(task.get("focus", "")).strip()
        if not focus:
            raise AgentOutputError("task focus is required")
        path = task.get("source_path")
        if not isinstance(path, str) or not path:
            raise AgentOutputError("task requires an agent-visible source_path")
        return "read_source_file", {"path": path}

    @classmethod
    def _triage_requests(
        cls, state: AgentState, task: Mapping[str, Any]
    ) -> tuple[tuple[str, str, dict[str, Any]], ...]:
        focus = str(task.get("focus", "")).strip()
        source_tool, source_arguments = cls._source_request(task)
        requests: list[tuple[str, str, dict[str, Any]]] = [
            ("triage.read_source_file", source_tool, source_arguments)
        ]
        if state.condition_id == "C1":
            entity_id = task.get("entity_id")
            if not isinstance(entity_id, str) or not entity_id:
                raise AgentOutputError("C1 task requires an entity_id")
            requests.extend(
                [
                    ("triage.read_function", "read_function", {"entity_id": entity_id}),
                    (
                        "triage.get_call_graph",
                        "get_call_graph",
                        {"entity_id": entity_id, "direction": "forward", "depth": 2, "node_limit": 20},
                    ),
                ]
            )
        elif state.condition_id == "C2":
            requests.append(
                ("triage.search_knowledge", "search_knowledge", {"query": focus, "top_k": 3})
            )
        elif state.condition_id in {"C3", "C4"}:
            facts = task.get("facts", [])
            if not isinstance(facts, list) or not all(
                isinstance(item, (str, int, float, bool)) for item in facts
            ):
                raise AgentOutputError("task facts must be scalar values")
            mode = "ungated" if state.condition_id == "C3" else "gated"
            requests.append(
                (
                    "triage.retrieve_for_state",
                    "retrieve_for_state",
                    {
                        "routing_mode": mode,
                        "top_k": 3,
                        "state": {"focus": focus, "facts": list(facts)},
                    },
                )
            )
        return tuple(requests)

    def _read_triage(self, state: AgentState, task: Mapping[str, Any]) -> tuple[dict[str, Any], ...]:
        responses: list[dict[str, Any]] = []
        for operation_id, tool_name, arguments in self._triage_requests(state, task):
            response = self._client.call(tool_name, arguments, operation_id=operation_id)
            responses.append(response)
            if isinstance(response.get("error"), Mapping):
                break
        return tuple(responses)

    @classmethod
    def _inspection_requests(
        cls, state: AgentState, task: Mapping[str, Any], stage: str
    ) -> tuple[tuple[str, str, dict[str, Any]], ...]:
        focus = str(task.get("focus", "")).strip()
        if state.condition_id == "C1":
            entity_id = task.get("entity_id")
            if not isinstance(entity_id, str) or not entity_id:
                raise AgentOutputError("C1 task requires an entity_id")
            return (
                (
                    "{}.get_call_graph".format(stage),
                    "get_call_graph",
                    {"entity_id": entity_id, "direction": "forward", "depth": 2, "node_limit": 20},
                ),
            )
        if state.condition_id == "C2":
            source_tool, source_arguments = cls._source_request(task)
            return (
                ("{}.read_source_file".format(stage), source_tool, source_arguments),
                ("{}.search_knowledge".format(stage), "search_knowledge", {"query": focus, "top_k": 3}),
            )
        if state.condition_id in {"C3", "C4"}:
            facts = task.get("facts", [])
            if not isinstance(facts, list) or not all(
                isinstance(item, (str, int, float, bool)) for item in facts
            ):
                raise AgentOutputError("task facts must be scalar values")
            mode = "ungated" if state.condition_id == "C3" else "gated"
            source_tool, source_arguments = cls._source_request(task)
            return (
                ("{}.{}".format(stage, source_tool), source_tool, source_arguments),
                (
                    "{}.retrieve_for_state".format(stage),
                    "retrieve_for_state",
                    {
                        "routing_mode": mode,
                        "top_k": 3,
                        "state": {"focus": focus, "facts": list(facts)},
                    },
                ),
            )
        tool_name, arguments = cls._source_request(task)
        return (("{}.read_source_file".format(stage), tool_name, arguments),)

    def _read_inspection(
        self, state: AgentState, task: Mapping[str, Any], stage: str
    ) -> tuple[dict[str, Any], ...]:
        responses: list[dict[str, Any]] = []
        for operation_id, tool_name, arguments in self._inspection_requests(state, task, stage):
            response = self._client.call(tool_name, arguments, operation_id=operation_id)
            responses.append(response)
            if isinstance(response.get("error"), Mapping):
                break
        return tuple(responses)

    @staticmethod
    def _ledger_dicts(ledger: tuple[EvidenceReference, ...]) -> list[dict[str, str]]:
        return [reference.to_dict() for reference in ledger]

    @staticmethod
    def _validate_references(refs: list[str], ledger: tuple[EvidenceReference, ...]) -> None:
        allowed = {reference.ref for reference in ledger}
        if not set(refs).issubset(allowed):
            raise EvidenceProvenanceError("citation or evidence reference is not in the MCP evidence ledger")

    def _message(
        self,
        *,
        task: Mapping[str, Any],
        state: AgentState,
        responses: tuple[dict[str, Any], ...] = (),
        evidence_ledger: tuple[EvidenceReference, ...] | None = None,
        stage_evidence: tuple[EvidenceReference, ...] = (),
    ) -> dict[str, Any]:
        ledger = evidence_ledger if evidence_ledger is not None else state.evidence_ledger
        return sanitize_agent_visible(
            {
                "stage": self.stage,
                "task": dict(task),
                "state": {
                    "condition_id": state.condition_id,
                    "candidate_queue": list(state.candidate_queue),
                    "hypotheses": list(state.hypotheses),
                    "evidence_gaps": list(state.evidence_gaps),
                },
                "evidence_ledger": self._ledger_dicts(ledger),
                "stage_evidence_refs": self._ledger_dicts(stage_evidence),
                "mcp_responses": [
                    dict(response.get("result", {}))
                    for response in responses
                    if isinstance(response.get("result"), Mapping)
                ],
            }
        )

    @staticmethod
    def _string_list(value: Any, field_name: str) -> list[str]:
        if not isinstance(value, list) or not all(isinstance(item, str) and item for item in value):
            raise AgentOutputError("{} must be a list of non-empty strings".format(field_name))
        return list(value)

    @staticmethod
    def _mapping_list(value: Any, field_name: str) -> list[dict[str, Any]]:
        if not isinstance(value, list) or not all(isinstance(item, Mapping) for item in value):
            raise AgentOutputError("{} must be a list of objects".format(field_name))
        return [dict(item) for item in value]

    def _generate(self, message: dict[str, Any]) -> ProviderExecutionResult:
        if self._execution_budget is None:
            raise RuntimeError("workers require an execution budget provider")
        budget = self._execution_budget()
        self._last_execution_budget = budget
        generate = lambda: self._backend.generate(self.stage, message, budget)
        result = (
            self._execute_external("llm.{}".format(self.stage), generate)
            if self._execute_external is not None
            else generate()
        )
        if not isinstance(result, ProviderExecutionResult):
            raise ProviderUsageError("backend must return ProviderExecutionResult")
        return result


class TriageAgent(_McpOnlyWorker):
    stage = "triage"

    def run(self, task: Mapping[str, Any], state: AgentState) -> WorkerOutcome:
        self._last_execution_budget = None
        responses = self._read_triage(state, task)
        if any(isinstance(response.get("error"), Mapping) for response in responses):
            return WorkerOutcome(self.stage, {}, responses)
        ledger = self._client.pending_evidence()
        execution = self._generate(
            self._message(
                task=task,
                state=state,
                responses=responses,
                evidence_ledger=ledger,
                stage_evidence=ledger,
            )
        )
        payload = sanitize_agent_output(
            execution.agent_output,
            allowed_fields={"candidate_ids"},
        )
        payload["candidate_ids"] = self._string_list(payload.get("candidate_ids", []), "candidate_ids")
        self._validate_references(payload["candidate_ids"], ledger)
        return WorkerOutcome(
            self.stage,
            payload,
            responses,
            execution_budget=self._last_execution_budget,
            provider_usage=execution.usage,
        )


class AnalyzerAgent(_McpOnlyWorker):
    stage = "analyze"

    def run(self, task: Mapping[str, Any], state: AgentState) -> WorkerOutcome:
        self._last_execution_budget = None
        responses = self._read_inspection(state, task, self.stage)
        if any(isinstance(response.get("error"), Mapping) for response in responses):
            return WorkerOutcome(self.stage, {}, responses)
        stage_evidence = self._client.pending_evidence()
        ledger = _merge_ledger(state.evidence_ledger, stage_evidence)
        execution = self._generate(
            self._message(
                task=task,
                state=state,
                responses=responses,
                evidence_ledger=ledger,
                stage_evidence=stage_evidence,
            )
        )
        payload = sanitize_agent_output(
            execution.agent_output,
            allowed_fields={
                "hypothesis",
                "citations",
                "applicability",
                "evidence_gaps",
                "adopted_refs",
            },
        )
        if not isinstance(payload.get("hypothesis"), str) or not payload["hypothesis"].strip():
            raise AgentOutputError("analyzer hypothesis is required")
        payload["citations"] = self._string_list(payload.get("citations", []), "citations")
        if not payload["citations"]:
            raise AgentOutputError("analyzer hypothesis requires citations")
        self._validate_references(payload["citations"], stage_evidence)
        payload["applicability"] = self._string_list(payload.get("applicability", []), "applicability")
        payload["evidence_gaps"] = self._string_list(payload.get("evidence_gaps", []), "evidence_gaps")
        payload["adopted_refs"] = self._string_list(payload.get("adopted_refs", []), "adopted_refs")
        self._validate_references(payload["adopted_refs"], stage_evidence)
        return WorkerOutcome(
            self.stage,
            payload,
            responses,
            execution_budget=self._last_execution_budget,
            provider_usage=execution.usage,
        )


class VerifierAgent(_McpOnlyWorker):
    stage = "verify"

    def run(self, task: Mapping[str, Any], state: AgentState) -> WorkerOutcome:
        self._last_execution_budget = None
        responses = self._read_inspection(state, task, self.stage)
        if any(isinstance(response.get("error"), Mapping) for response in responses):
            return WorkerOutcome(self.stage, {}, responses)
        stage_evidence = self._client.pending_evidence()
        ledger = _merge_ledger(state.evidence_ledger, stage_evidence)
        execution = self._generate(
            self._message(
                task=task,
                state=state,
                responses=responses,
                evidence_ledger=ledger,
                stage_evidence=stage_evidence,
            )
        )
        payload = sanitize_agent_output(
            execution.agent_output,
            allowed_fields={"decision", "evidence", "claims"},
        )
        if payload.get("decision") not in {"vulnerable", "protected", "inconclusive"}:
            raise AgentOutputError("verifier decision must be vulnerable, protected, or inconclusive")
        payload["evidence"] = self._mapping_list(payload.get("evidence", []), "evidence")
        payload["claims"] = self._mapping_list(payload.get("claims", []), "claims")
        for evidence in payload["evidence"]:
            if not isinstance(evidence.get("ref"), str) or not isinstance(evidence.get("claim"), str):
                raise AgentOutputError("verifier evidence requires ref and claim")
        self._validate_references(
            [str(item["ref"]) for item in payload["evidence"]], stage_evidence
        )
        return WorkerOutcome(
            self.stage,
            payload,
            responses,
            execution_budget=self._last_execution_budget,
            provider_usage=execution.usage,
        )


def _merge_ledger(
    current: tuple[EvidenceReference, ...],
    incoming: tuple[EvidenceReference, ...],
) -> tuple[EvidenceReference, ...]:
    merged = list(current)
    seen = {reference.ref for reference in current}
    for reference in incoming:
        if reference.ref not in seen:
            seen.add(reference.ref)
            merged.append(reference)
    return tuple(merged)

