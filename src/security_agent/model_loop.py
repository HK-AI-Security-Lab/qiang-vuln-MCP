"""A bounded loop where the model, not the harness, selects the next tool."""

from __future__ import annotations

from dataclasses import dataclass, field
from datetime import datetime, timezone
from time import perf_counter
from typing import Any, Callable, Mapping, Protocol, Tuple, runtime_checkable

from code_knowledge.security_contracts import SecurityConclusion
from execution_audit import DurableAuditJournal, ExecutionEnvelope

from .receipt import DecisionReceipt
from .tool_gateway import LocalServiceToolGateway, ToolDefinition, ToolGateway


class AgentProtocolError(RuntimeError):
    """The model emitted an invalid action or unsupported conclusion."""


@dataclass(frozen=True)
class SecurityAgentTask:
    task_id: str
    instruction: str
    max_steps: int = 12

    def __post_init__(self) -> None:
        if not self.task_id or not self.instruction.strip():
            raise ValueError("SecurityAgentTask requires task_id and instruction")
        if not isinstance(self.max_steps, int) or isinstance(self.max_steps, bool) or self.max_steps < 1:
            raise ValueError("max_steps must be a positive integer")


@dataclass(frozen=True)
class ToolCall:
    name: str
    arguments: Mapping[str, Any] = field(default_factory=dict)
    receipt: DecisionReceipt = field(default_factory=DecisionReceipt.uninstrumented)

    def __post_init__(self) -> None:
        if not self.name or not isinstance(self.arguments, Mapping):
            raise ValueError("ToolCall requires a name and argument object")
        if not isinstance(self.receipt, DecisionReceipt):
            raise ValueError("ToolCall receipt must be a DecisionReceipt")

    @property
    def purpose(self) -> str:
        return self.receipt.intent_detail

    @property
    def expected_evidence(self) -> str:
        return self.receipt.expected_signal

    @property
    def observation_assessment(self) -> str:
        return self.receipt.previous_observation_effect

    @property
    def relied_on_evidence_ids(self) -> Tuple[str, ...]:
        return self.receipt.dependent_evidence_ids


@dataclass(frozen=True)
class AgentStep:
    sequence: int
    action: ToolCall
    response: Mapping[str, Any]
    started_at: str = ""
    ended_at: str = ""
    duration_ms: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {
            "sequence": self.sequence,
            "action": {
                "name": self.action.name,
                "arguments": dict(self.action.arguments),
                "decision_receipt": self.action.receipt.to_dict(),
            },
            "response": dict(self.response),
            "started_at": self.started_at,
            "ended_at": self.ended_at,
            "duration_ms": self.duration_ms,
        }


@dataclass(frozen=True)
class AgentState:
    task: SecurityAgentTask
    steps: Tuple[AgentStep, ...] = ()
    evidence_ids: Tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "task": {
                "task_id": self.task.task_id,
                "instruction": self.task.instruction,
                "max_steps": self.task.max_steps,
            },
            "steps": [step.to_dict() for step in self.steps],
            "evidence_ids": list(self.evidence_ids),
        }


@runtime_checkable
class SecurityAgentBackend(Protocol):
    def decide(self, state: AgentState) -> ToolCall | SecurityConclusion:
        """Select the next tool call or finish with an evidence-backed conclusion."""


@dataclass(frozen=True)
class AgentRunResult:
    task_id: str
    conclusion: SecurityConclusion
    steps: Tuple[AgentStep, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "task_id": self.task_id,
            "conclusion": self.conclusion.to_dict(),
            "steps": [step.to_dict() for step in self.steps],
        }


def _now() -> str:
    return datetime.now(timezone.utc).isoformat()


class SecurityAgentRunner:
    """Run the model/tool loop with synchronous, durable event capture."""

    def __init__(
        self,
        *,
        gateway: ToolGateway | None = None,
        backend: SecurityAgentBackend,
        on_event: Callable[[Mapping[str, Any]], None] | None = None,
        audit_journal: DurableAuditJournal | None = None,
        service: Any = None,
        context: Any = None,
    ) -> None:
        if gateway is not None and service is not None:
            raise ValueError("provide gateway or legacy service/context, not both")
        if gateway is None:
            if service is None:
                raise ValueError("SecurityAgentRunner requires a tool gateway")
            gateway = LocalServiceToolGateway(service, context)
        if not isinstance(gateway, ToolGateway):
            raise ValueError("gateway does not implement the ToolGateway contract")
        definitions = gateway.list_tools()
        if not definitions:
            raise ValueError("tool gateway exposed no tools")
        self.gateway = gateway
        self.tool_definitions: tuple[ToolDefinition, ...] = tuple(definitions)
        self.tool_names = frozenset(definition.name for definition in definitions)
        self.backend = backend
        self.on_event = on_event
        self.audit_journal = audit_journal

    def _emit(
        self,
        event_type: str,
        payload: Mapping[str, Any] | None = None,
        *,
        envelope: ExecutionEnvelope | None = None,
    ) -> None:
        normalized = dict(payload or {})
        if self.audit_journal is not None:
            self.audit_journal.append(event_type, normalized, envelope=envelope)
        if self.on_event is not None:
            event: dict[str, Any] = {"event": event_type, **normalized}
            if envelope is not None:
                event["execution"] = envelope.to_dict()
            self.on_event(event)

    def _backend_metadata(self) -> dict[str, Any]:
        metadata: dict[str, Any] = {"backend": type(self.backend).__name__}
        model = getattr(self.backend, "model", None)
        if isinstance(model, str) and model:
            metadata["model"] = model
        return metadata

    def _tool_metadata(self, tool_name: str | None = None) -> dict[str, Any]:
        metadata: dict[str, Any] = {
            "service": self.gateway.gateway_name,
            "gateway": self.gateway.gateway_name,
        }
        metadata.update(dict(self.gateway.metadata(tool_name)))
        return metadata

    @staticmethod
    def _decision_output(decision: Any) -> Any:
        if isinstance(decision, ToolCall):
            return {
                "type": "tool_call",
                "name": decision.name,
                "arguments": dict(decision.arguments),
                "decision_receipt": decision.receipt.to_dict(),
            }
        if isinstance(decision, SecurityConclusion):
            return {"type": "conclusion", **decision.to_dict()}
        return {"type": type(decision).__name__, "value": repr(decision)}

    def _agent_envelope(
        self,
        *,
        status: str,
        run_input: Mapping[str, Any],
        started_at: str,
        started: float,
        output: Any = None,
        error: BaseException | None = None,
    ) -> ExecutionEnvelope:
        ended_at = "" if status == "started" else _now()
        return ExecutionEnvelope.create(
            component="agent",
            operation="security_investigation",
            status=status,
            input_value=run_input,
            output_value=output,
            error=error,
            started_at=started_at,
            ended_at=ended_at,
            duration_ms=None if status == "started" else round((perf_counter() - started) * 1000, 3),
            metadata={"runner": type(self).__name__},
        )

    def run(self, task: SecurityAgentTask) -> AgentRunResult:
        state = AgentState(task=task)
        run_input = {
            "task_id": task.task_id,
            "instruction": task.instruction,
            "max_steps": task.max_steps,
        }
        run_started_at = _now()
        run_started = perf_counter()
        self._emit(
            "agent.run.started",
            {"task_id": task.task_id, "max_steps": task.max_steps},
            envelope=self._agent_envelope(
                status="started",
                run_input=run_input,
                started_at=run_started_at,
                started=run_started,
            ),
        )
        try:
            for sequence in range(task.max_steps):
                decision = self._request_decision(task, state, sequence)
                if isinstance(decision, SecurityConclusion):
                    self._validate_conclusion(decision, state)
                    result = AgentRunResult(task.task_id, decision, state.steps)
                    self._emit(
                        "agent.run.completed",
                        {
                            "task_id": task.task_id,
                            "verdict": decision.verdict,
                            "step_count": len(state.steps),
                        },
                        envelope=self._agent_envelope(
                            status="ok",
                            run_input=run_input,
                            started_at=run_started_at,
                            started=run_started,
                            output=result.to_dict(),
                        ),
                    )
                    return result
                if not isinstance(decision, ToolCall):
                    raise AgentProtocolError("backend must return ToolCall or SecurityConclusion")
                if decision.name not in self.tool_names:
                    raise AgentProtocolError("model selected a tool not exposed by the gateway")
                unknown_dependencies = set(decision.relied_on_evidence_ids) - set(state.evidence_ids)
                if unknown_dependencies:
                    raise AgentProtocolError("tool decision references evidence not observed in this run")
                self._emit(
                    "agent.decision.accepted",
                    {
                        "task_id": task.task_id,
                        "sequence": sequence,
                        "tool": decision.name,
                        "receipt": decision.receipt.to_dict(),
                    },
                )
                response, started_at, ended_at, duration_ms = self._call_tool(
                    task, decision, sequence
                )
                step = AgentStep(
                    sequence=sequence,
                    action=decision,
                    response=response,
                    started_at=started_at,
                    ended_at=ended_at,
                    duration_ms=duration_ms,
                )
                observed = list(state.evidence_ids)
                newly_observed: list[str] = []
                if response.get("ok"):
                    result_payload = response.get("result")
                    if isinstance(result_payload, Mapping):
                        evidence = result_payload.get("evidence", [])
                        if isinstance(evidence, list):
                            for item in evidence:
                                if isinstance(item, Mapping) and isinstance(item.get("evidence_id"), str):
                                    evidence_id = str(item["evidence_id"])
                                    if evidence_id not in observed:
                                        observed.append(evidence_id)
                                        newly_observed.append(evidence_id)
                if newly_observed:
                    self._emit(
                        "evidence.observed",
                        {
                            "task_id": task.task_id,
                            "sequence": sequence,
                            "tool": decision.name,
                            "evidence_ids": newly_observed,
                        },
                    )
                state = AgentState(
                    task=task,
                    steps=(*state.steps, step),
                    evidence_ids=tuple(observed),
                )
            conclusion = SecurityConclusion(
                verdict="inconclusive",
                rationale="The bounded investigation ended before the model produced a supported verdict.",
                evidence_ids=state.evidence_ids,
            )
            result = AgentRunResult(task.task_id, conclusion, state.steps)
            self._emit(
                "agent.run.completed",
                {
                    "task_id": task.task_id,
                    "verdict": conclusion.verdict,
                    "step_count": len(state.steps),
                    "completion_reason": "max_steps",
                },
                envelope=self._agent_envelope(
                    status="ok",
                    run_input=run_input,
                    started_at=run_started_at,
                    started=run_started,
                    output=result.to_dict(),
                ),
            )
            return result
        except Exception as exc:
            self._emit(
                "agent.run.failed",
                {"task_id": task.task_id, "completed_steps": len(state.steps)},
                envelope=self._agent_envelope(
                    status="error",
                    run_input=run_input,
                    started_at=run_started_at,
                    started=run_started,
                    output={"completed_steps": [step.to_dict() for step in state.steps]},
                    error=exc,
                ),
            )
            raise

    def _request_decision(
        self, task: SecurityAgentTask, state: AgentState, sequence: int
    ) -> ToolCall | SecurityConclusion:
        model_input = state.to_dict()
        started_at = _now()
        started = perf_counter()
        metadata = self._backend_metadata()
        self._emit(
            "model.request.started",
            {"task_id": task.task_id, "sequence": sequence},
            envelope=ExecutionEnvelope.create(
                component="model",
                operation="decide",
                status="started",
                input_value=model_input,
                started_at=started_at,
                metadata=metadata,
            ),
        )
        try:
            decision = self.backend.decide(state)
        except Exception as exc:
            self._emit(
                "model.request.failed",
                {"task_id": task.task_id, "sequence": sequence},
                envelope=ExecutionEnvelope.create(
                    component="model",
                    operation="decide",
                    status="error",
                    input_value=model_input,
                    output_value=None,
                    error=exc,
                    started_at=started_at,
                    ended_at=_now(),
                    duration_ms=round((perf_counter() - started) * 1000, 3),
                    metadata=metadata,
                ),
            )
            raise
        self._emit(
            "model.response.received",
            {"task_id": task.task_id, "sequence": sequence},
            envelope=ExecutionEnvelope.create(
                component="model",
                operation="decide",
                status="ok",
                input_value=model_input,
                output_value=self._decision_output(decision),
                started_at=started_at,
                ended_at=_now(),
                duration_ms=round((perf_counter() - started) * 1000, 3),
                metadata=metadata,
            ),
        )
        return decision

    def _call_tool(
        self, task: SecurityAgentTask, decision: ToolCall, sequence: int
    ) -> tuple[Mapping[str, Any], str, str, float]:
        metadata = self._tool_metadata(decision.name)
        tool_input = {
            "name": decision.name,
            "arguments": dict(decision.arguments),
            "context": metadata,
        }
        started_at = _now()
        started = perf_counter()
        self._emit(
            "mcp.tool.started",
            {"task_id": task.task_id, "sequence": sequence, "tool": decision.name},
            envelope=ExecutionEnvelope.create(
                component="mcp_tool",
                operation=decision.name,
                status="started",
                input_value=tool_input,
                started_at=started_at,
                metadata=metadata,
            ),
        )
        try:
            response = self.gateway.call_tool(decision.name, dict(decision.arguments))
        except Exception as exc:
            ended_at = _now()
            duration_ms = round((perf_counter() - started) * 1000, 3)
            self._emit(
                "mcp.tool.failed",
                {"task_id": task.task_id, "sequence": sequence, "tool": decision.name},
                envelope=ExecutionEnvelope.create(
                    component="mcp_tool",
                    operation=decision.name,
                    status="error",
                    input_value=tool_input,
                    output_value=None,
                    error=exc,
                    started_at=started_at,
                    ended_at=ended_at,
                    duration_ms=duration_ms,
                    metadata=metadata,
                ),
            )
            raise
        ended_at = _now()
        duration_ms = round((perf_counter() - started) * 1000, 3)
        tool_ok = bool(response.get("ok"))
        self._emit(
            "mcp.tool.completed",
            {
                "task_id": task.task_id,
                "sequence": sequence,
                "tool": decision.name,
                "ok": tool_ok,
                "duration_ms": duration_ms,
            },
            envelope=ExecutionEnvelope.create(
                component="mcp_tool",
                operation=decision.name,
                status="ok" if tool_ok else "error",
                input_value=tool_input,
                output_value=response,
                error=(
                    None
                    if tool_ok
                    else {
                        "type": "ToolError",
                        "message": str(response.get("error", "tool returned ok=false")),
                    }
                ),
                started_at=started_at,
                ended_at=ended_at,
                duration_ms=duration_ms,
                metadata=metadata,
            ),
        )
        return response, started_at, ended_at, duration_ms

    @staticmethod
    def _validate_conclusion(conclusion: SecurityConclusion, state: AgentState) -> None:
        unknown = set(conclusion.evidence_ids) - set(state.evidence_ids)
        if unknown:
            raise AgentProtocolError("conclusion references evidence not observed in this run")
