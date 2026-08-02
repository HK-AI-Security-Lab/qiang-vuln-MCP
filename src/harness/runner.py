"""Deterministic local runner for the fixed three-Agent vulnerability Harness."""

from __future__ import annotations

import math
import threading
import time
from dataclasses import replace
from pathlib import Path
from typing import Any, Callable, Mapping

from .contracts import (
    AgentState,
    BudgetState,
    EvidenceReference,
    ExecutionBudget,
    HarnessConfig,
    HarnessResult,
    Phase,
    ProcessTrace,
    ProviderUsage,
    RunStatus,
    TraceEvent,
    Verdict,
    McpCallIntent,
    stable_hash,
)
from .mcp_client import (
    ExternalCallTimeout,
    HarnessMcpClient,
    McpCallInterrupted,
    McpCallRecord,
)
from .persistence import CheckpointInterrupted, CheckpointStore
from .sanitize import AgentOutputError, sanitize_agent_visible
from .state_machine import PhaseMachine
from .workers import (
    AnalyzerAgent,
    EvidenceProvenanceError,
    LlmBackend,
    ProviderUsageError,
    TriageAgent,
    VerifierAgent,
    WorkerOutcome,
)


class HarnessRunner:
    """Runs or resumes exactly ``INIT -> INDEX -> TRIAGE -> ANALYZE -> VERIFY -> REPORT``."""

    def __init__(
        self,
        *,
        config: HarnessConfig,
        client: HarnessMcpClient,
        backend: LlmBackend,
        checkpoint_root: Path,
        clock: Callable[[], float] = time.monotonic,
        checkpoint_failure_hook: Callable[[str], None] | None = None,
        executor: Callable[[Callable[[], Any], float, str], Any] | None = None,
    ) -> None:
        self.config = config
        self.client = client
        self._backend = backend
        self._store = CheckpointStore(Path(checkpoint_root), failure_hook=checkpoint_failure_hook)
        self._clock = clock
        self._executor = executor or self._timeout_aware_executor
        self._machine = PhaseMachine()
        self._started_at = 0.0
        self._last_tick = 0.0
        self._active_state: AgentState | None = None
        self._active_trace: ProcessTrace | None = None

    def run(self, *, run_id: str, task: Mapping[str, Any]) -> HarnessResult:
        if not self.client.is_bound_to(run_id=run_id, condition_id=self.config.condition_id):
            raise ValueError("HarnessMcpClient capability is not bound to this run and condition")
        safe_task = sanitize_agent_visible(dict(task))
        if not isinstance(safe_task, dict):
            raise AgentOutputError("task must be an object")
        task_id = self._task_id(safe_task)
        task_hash = stable_hash(safe_task)
        checkpoint_path, _ = self._store.paths_for(run_id)
        if checkpoint_path.exists():
            state, trace = self._store.load(run_id=run_id, config=self.config, task_hash=task_hash)
            if state.task_id != task_id:
                raise ValueError("run_id is already bound to a different task")
        else:
            state = AgentState.create(
                run_id=run_id,
                task_id=task_id,
                config=self.config,
                task_hash=task_hash,
            )
            trace = ProcessTrace.create(run_id=run_id, task_id=task_id, config=self.config)

        self._started_at = self._clock()
        self._last_tick = self._started_at
        self._active_state, self._active_trace = state, trace
        self.client.set_remaining_tool_budget(max(0, self.config.tool_budget - state.budget.tool_calls))
        self.client.configure_run(
            expected_snapshot_hash=state.mcp_snapshot_hash or self.config.mcp_snapshot_hash,
            intent_handler=self._persist_intent,
            record_handler=self._persist_mcp_record,
            external_call=self._external_call,
        )

        if state.phase is Phase.REPORT and state.run_status in {
            RunStatus.SUCCEEDED,
            RunStatus.FAILED,
        }:
            return self._result(state)
        if state.pending_intents:
            state = self._record_error(
                state,
                trace,
                {
                    "code": "operation_interrupted",
                    "message": "a durable MCP operation intent has no completed result",
                },
            )
            state = replace(state, pending_intents=())
            self._active_state = state
            self._commit(state, trace)
        interrupted = self._completed_operation_without_agent(state, trace)
        if interrupted is not None:
            state = self._record_error(
                state,
                trace,
                {
                    "code": "operation_interrupted",
                    "message": "a completed MCP operation lacks its worker event",
                },
            )
        if state.run_status is RunStatus.PENDING:
            state = state.with_run_status(RunStatus.RUNNING)
            trace.append(self._event(state, step_id="run.start", event_type="run"))
            self._commit(state, trace)
            self._active_state = state

        if state.phase is Phase.INIT:
            state = self._transition(state, trace, Phase.INDEX)
        if state.phase is Phase.INDEX:
            state = self._transition(state, trace, Phase.TRIAGE)
        if state.phase is Phase.TRIAGE:
            state = self._execute_stage(
                state,
                trace,
                safe_task,
                TriageAgent(
                    self.client,
                    self._backend,
                    execute_external=self._external_call,
                    execution_budget=self._execution_budget,
                ),
            )
            state = self._transition(state, trace, Phase.ANALYZE)
        if state.phase is Phase.ANALYZE:
            state = self._execute_stage(
                state,
                trace,
                safe_task,
                AnalyzerAgent(
                    self.client,
                    self._backend,
                    execute_external=self._external_call,
                    execution_budget=self._execution_budget,
                ),
            )
            state = self._transition(state, trace, Phase.VERIFY)
        if state.phase is Phase.VERIFY:
            state = self._execute_verification(state, trace, safe_task)
            state = self._transition(state, trace, Phase.REPORT)
        if state.phase is Phase.REPORT:
            state = self._report(state, trace)
        return self._result(state)

    def resume(self, *, run_id: str, task: Mapping[str, Any]) -> HarnessResult:
        return self.run(run_id=run_id, task=task)

    @staticmethod
    def _task_id(task: Mapping[str, Any]) -> str:
        value = task.get("task_id", task.get("case_id", "task"))
        if not isinstance(value, str) or not value:
            raise AgentOutputError("task_id must be a non-empty string")
        return value

    def _transition(self, state: AgentState, trace: ProcessTrace, target: Phase) -> AgentState:
        state = self._tick(state)
        transitioned = self._machine.transition(state, target)
        trace.append(
            self._event(
                transitioned,
                step_id="phase.{}".format(target.value.lower()),
                event_type="phase",
            )
        )
        self._commit(transitioned, trace)
        self._active_state = transitioned
        return transitioned

    def _execute_stage(
        self,
        state: AgentState,
        trace: ProcessTrace,
        task: Mapping[str, Any],
        worker: TriageAgent | AnalyzerAgent,
    ) -> AgentState:
        step_id = "agent.{}".format(worker.stage)
        if trace.has_step(step_id):
            return state
        state = self._tick(state)
        if state.errors:
            return state
        exhausted = self._budget_error(state)
        if exhausted is not None:
            return self._record_error(state, trace, exhausted)
        started = self._clock()
        self._active_state, self._active_trace = state, trace
        try:
            outcome = worker.run(task, state)
        except CheckpointInterrupted:
            raise
        except McpCallInterrupted:
            raise
        except ExternalCallTimeout:
            state = self._active_state or state
            state, _ = self._record_calls(state, trace)
            return self._record_error(state, trace, self._timeout_error())
        except ProviderUsageError as exc:
            state = self._active_state or state
            state, _ = self._record_calls(state, trace)
            return self._record_error(
                state, trace, {"code": "provider_usage_invalid", "message": str(exc)}
            )
        except EvidenceProvenanceError as exc:
            state = self._active_state or state
            state, _ = self._record_calls(state, trace)
            return self._record_error(
                state,
                trace,
                {"code": "evidence_provenance_rejected", "message": str(exc)},
            )
        except AgentOutputError as exc:
            state = self._active_state or state
            state, _ = self._record_calls(state, trace)
            return self._record_error(
                state,
                trace,
                {"code": "agent_output_rejected", "message": str(exc)},
            )
        except Exception:
            state = self._active_state or state
            state, _ = self._record_calls(state, trace)
            return self._record_error(
                state,
                trace,
                {"code": "agent_failure", "message": "worker execution failed"},
            )
        state = self._active_state or state
        state, call_errors = self._record_calls(state, trace)
        if call_errors:
            return state
        if outcome.error is not None:
            return self._record_error(state, trace, outcome.error)
        state = self._tick(state)
        if self._budget_error(state) is not None:
            return self._record_error(state, trace, self._budget_error(state))
        tokens, token_error = self._validated_provider_usage(
            state, outcome.execution_budget, outcome.provider_usage
        )
        if token_error is not None:
            return self._record_error(state, trace, token_error)
        state = self._apply_tokens(state, tokens)
        trace.append(
            self._event(
                state,
                step_id=step_id,
                event_type="agent",
                adopted=(
                    self._select_ledger(state.evidence_ledger, outcome.payload.get("adopted_refs", []))
                    if worker.stage == "analyze"
                    else ()
                ),
                hypotheses=(
                    [
                        {
                            "statement": outcome.payload["hypothesis"],
                            "citations": outcome.payload.get("citations", []),
                            "applicability": outcome.payload.get("applicability", []),
                            "evidence_gaps": outcome.payload.get("evidence_gaps", []),
                        }
                    ]
                    if worker.stage == "analyze"
                    else []
                ),
                token_count=tokens,
                latency_ms=int(max(0.0, self._clock() - started) * 1000),
            )
        )
        if worker.stage == "triage":
            state = replace(state, candidate_queue=tuple(outcome.payload["candidate_ids"]))
        else:
            hypothesis = {
                "statement": outcome.payload["hypothesis"],
                "citations": list(outcome.payload["citations"]),
                "applicability": list(outcome.payload["applicability"]),
            }
            state = replace(
                state,
                hypotheses=(*state.hypotheses, hypothesis),
                evidence_gaps=tuple(outcome.payload["evidence_gaps"]),
            )
        self._commit(state, trace)
        self._active_state = state
        exhausted = self._budget_error(state)
        return self._record_error(state, trace, exhausted) if exhausted is not None else state

    def _execute_verification(
        self,
        state: AgentState,
        trace: ProcessTrace,
        task: Mapping[str, Any],
    ) -> AgentState:
        step_id = "agent.verify"
        if trace.has_step(step_id):
            return state
        state = self._tick(state)
        exhausted = self._budget_error(state)
        if exhausted is not None or state.errors:
            return self._forced_inconclusive(state, trace, exhausted)
        started = self._clock()
        worker = VerifierAgent(
            self.client,
            self._backend,
            execute_external=self._external_call,
            execution_budget=self._execution_budget,
        )
        self._active_state, self._active_trace = state, trace
        try:
            outcome = worker.run(task, state)
        except CheckpointInterrupted:
            raise
        except McpCallInterrupted:
            raise
        except ExternalCallTimeout:
            state = self._active_state or state
            state, _ = self._record_calls(state, trace)
            state = self._record_error(state, trace, self._timeout_error())
            return self._forced_inconclusive(state, trace, None)
        except ProviderUsageError as exc:
            state = self._active_state or state
            state, _ = self._record_calls(state, trace)
            state = self._record_error(
                state, trace, {"code": "provider_usage_invalid", "message": str(exc)}
            )
            return self._forced_inconclusive(state, trace, None)
        except EvidenceProvenanceError as exc:
            state = self._record_error(
                state,
                trace,
                {"code": "evidence_provenance_rejected", "message": str(exc)},
            )
            return self._forced_inconclusive(state, trace, None)
        except AgentOutputError as exc:
            state = self._active_state or state
            state, _ = self._record_calls(state, trace)
            state = self._record_error(
                state, trace, {"code": "agent_output_rejected", "message": str(exc)}
            )
            return self._forced_inconclusive(state, trace, None)
        except Exception:
            state = self._active_state or state
            state, _ = self._record_calls(state, trace)
            state = self._record_error(
                state, trace, {"code": "agent_failure", "message": "worker execution failed"}
            )
            return self._forced_inconclusive(state, trace, None)
        state = self._active_state or state
        state, call_errors = self._record_calls(state, trace)
        if call_errors or outcome.error is not None:
            if outcome.error is not None:
                state = self._record_error(state, trace, outcome.error)
            return self._forced_inconclusive(state, trace, None)
        state = self._tick(state)
        exhausted = self._budget_error(state)
        if exhausted is not None:
            state = self._record_error(state, trace, exhausted)
            return self._forced_inconclusive(state, trace, None)

        tokens, token_error = self._validated_provider_usage(
            state, outcome.execution_budget, outcome.provider_usage
        )
        if token_error is not None:
            state = self._record_error(state, trace, token_error)
            return self._forced_inconclusive(state, trace, None)
        state = self._apply_tokens(state, tokens)
        if self._budget_error(state) is not None:
            state = self._record_error(state, trace, self._budget_error(state))
            return self._forced_inconclusive(state, trace, None)
        cited_refs = {
            citation
            for hypothesis in state.hypotheses
            for citation in hypothesis.get("citations", [])
            if isinstance(citation, str)
        }
        evidence_is_cited = all(
            item.get("ref") in cited_refs for item in outcome.payload["evidence"]
        )
        ledger_refs = {reference.ref for reference in state.evidence_ledger}
        evidence_is_recorded = all(
            item.get("ref") in ledger_refs for item in outcome.payload["evidence"]
        )
        if (
            state.evidence_gaps
            or not outcome.payload["evidence"]
            or not evidence_is_cited
            or not evidence_is_recorded
        ):
            state = self._record_error(
                state,
                trace,
                {
                    "code": (
                        "evidence_provenance_rejected"
                        if not evidence_is_recorded
                        else "required_evidence_missing"
                    ),
                    "message": "verdict requires resolved evidence gaps and cited code evidence",
                },
            )
            return self._forced_inconclusive(state, trace, None)
        verdict = Verdict(outcome.payload["decision"])
        trace.append(
            self._event(
                state,
                step_id=step_id,
                event_type="agent",
                evidence=outcome.payload["evidence"],
                claims=outcome.payload["claims"],
                verdict=verdict,
                token_count=tokens,
                latency_ms=int(max(0.0, self._clock() - started) * 1000),
            )
        )
        state = replace(state, final_verdict=verdict)
        self._commit(state, trace)
        self._active_state = state
        return state

    def _forced_inconclusive(
        self,
        state: AgentState,
        trace: ProcessTrace,
        error: dict[str, str] | None,
    ) -> AgentState:
        if error is not None:
            state = self._record_error(state, trace, error)
        if not trace.has_step("agent.verify"):
            trace.append(
                self._event(
                    state,
                    step_id="agent.verify",
                    event_type="agent",
                    verdict=Verdict.INCONCLUSIVE,
                    errors=state.errors[-1:] if state.errors else (),
                )
            )
        state = replace(state, final_verdict=Verdict.INCONCLUSIVE)
        self._commit(state, trace)
        self._active_state = state
        return state

    def _record_calls(
        self, state: AgentState, trace: ProcessTrace
    ) -> tuple[AgentState, list[dict[str, str]]]:
        records = self.client.drain_records()
        return state, [record.error for record in records if record.error is not None]

    def _persist_intent(self, intent: McpCallIntent) -> None:
        state, trace = self._require_active_run()
        if any(item.operation_id == intent.operation_id for item in state.pending_intents):
            raise McpCallInterrupted("MCP operation intent is already pending")
        if intent.operation_id in state.completed_operations:
            raise McpCallInterrupted("MCP operation has already completed")
        state = replace(
            state,
            pending_intents=(*state.pending_intents, intent),
            budget=replace(state.budget, tool_calls=state.budget.tool_calls + 1),
        )
        trace.append(
            self._event(
                state,
                step_id="intent.{}".format(intent.operation_id),
                event_type="intent",
                tool={
                    "name": intent.tool_name,
                    "operation_id": intent.operation_id,
                    "arguments_hash": intent.arguments_hash,
                },
            )
        )
        self._active_state = state
        self._commit(state, trace)

    def _persist_mcp_record(self, record: McpCallRecord) -> None:
        state, trace = self._require_active_run()
        pending = tuple(
            item for item in state.pending_intents if item.operation_id != record.operation_id
        )
        if record.operation_id not in state.completed_operations:
            completed = (*state.completed_operations, record.operation_id)
        else:
            completed = state.completed_operations
        snapshot = state.mcp_snapshot_hash
        if not snapshot and record.run_snapshot_hash and record.error is None:
            snapshot = record.run_snapshot_hash
        state = replace(
            state,
            pending_intents=pending,
            completed_operations=completed,
            mcp_snapshot_hash=snapshot,
            evidence_ledger=self._merge_ledger(state.evidence_ledger, record.evidence),
        )
        if not trace.has_step("tool.{}".format(record.operation_id)):
            trace.append(
                self._event(
                    state,
                    step_id="tool.{}".format(record.operation_id),
                    event_type="tool",
                    retrieved=self._ledger_dicts(record.retrieved),
                    exposed=self._ledger_dicts(record.exposed),
                    tool=record.to_trace_summary(),
                    latency_ms=record.latency_ms,
                    errors=() if record.error is None else (record.error,),
                )
            )
        if record.error is not None and record.error not in state.errors:
            state = replace(state, errors=(*state.errors, record.error))
            trace.append(
                self._event(
                    state,
                    step_id="error.{}".format(len(trace.events) + 1),
                    event_type="error",
                    errors=(record.error,),
                )
            )
        self._active_state = state
        self._commit(state, trace)

    def _require_active_run(self) -> tuple[AgentState, ProcessTrace]:
        if self._active_state is None or self._active_trace is None:
            raise RuntimeError("MCP calls are only valid while a Harness run is active")
        return self._active_state, self._active_trace

    @staticmethod
    def _completed_operation_without_agent(
        state: AgentState, trace: ProcessTrace
    ) -> str | None:
        stage = {
            Phase.TRIAGE: "triage",
            Phase.ANALYZE: "analyze",
            Phase.VERIFY: "verify",
        }.get(state.phase)
        if stage is None or trace.has_step("agent.{}".format(stage)):
            return None
        return next(
            (
                operation
                for operation in state.completed_operations
                if operation.startswith("{}.".format(stage))
            ),
            None,
        )

    @staticmethod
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

    @staticmethod
    def _ledger_dicts(ledger: tuple[EvidenceReference, ...]) -> list[dict[str, str]]:
        return [reference.to_dict() for reference in ledger]

    @classmethod
    def _select_ledger(
        cls,
        ledger: tuple[EvidenceReference, ...],
        refs: list[str] | tuple[str, ...],
    ) -> list[dict[str, str]]:
        available = {
            reference.ref: reference
            for reference in ledger
            if reference.kind == "knowledge"
        }
        selected: list[dict[str, str]] = []
        seen: set[str] = set()
        for ref in refs:
            if ref in available and ref not in seen:
                seen.add(ref)
                selected.append(available[ref].to_dict())
        return selected

    def _apply_tokens(self, state: AgentState, tokens: int) -> AgentState:
        return replace(
            state,
            budget=replace(state.budget, tokens_used=state.budget.tokens_used + tokens),
        )

    def _validated_provider_usage(
        self,
        state: AgentState,
        execution_budget: ExecutionBudget | None,
        usage: ProviderUsage | None,
    ) -> tuple[int, dict[str, str] | None]:
        if execution_budget is None:
            return 0, {
                "code": "provider_usage_invalid",
                "message": "provider completion has no execution budget",
            }
        if usage is None:
            return 0, {
                "code": "provider_usage_invalid",
                "message": "provider usage attestation is required",
            }
        if (
            not isinstance(usage.requested_max_tokens, int)
            or isinstance(usage.requested_max_tokens, bool)
            or usage.requested_max_tokens < 1
            or usage.requested_max_tokens > execution_budget.max_tokens
            or not isinstance(usage.provider_response_hash, str)
            or not usage.provider_response_hash
            or not isinstance(usage.provider_metadata, Mapping)
        ):
            return 0, {
                "code": "provider_usage_invalid",
                "message": "provider usage does not attest the requested execution budget",
            }
        value = usage.completion_tokens
        if (
            not isinstance(value, int)
            or isinstance(value, bool)
            or not math.isfinite(value)
            or value < 0
        ):
            return 0, {
                "code": "token_budget_invalid",
                "message": "Agent token report must be a finite non-negative integer",
            }
        remaining = self.config.token_budget - state.budget.tokens_used
        if value > usage.requested_max_tokens or value > remaining:
            return 0, {
                "code": "token_budget_exhausted",
                "message": "Agent token report exceeds the requested token budget",
            }
        return value, None

    @staticmethod
    def _timeout_aware_executor(
        operation: Callable[[], Any], timeout_seconds: float, operation_name: str
    ) -> Any:
        """Abandon late work; cancellation is best-effort and remote work may continue."""

        result: list[Any] = []
        error: list[BaseException] = []
        completed = threading.Event()

        def run() -> None:
            try:
                result.append(operation())
            except BaseException as exc:
                error.append(exc)
            finally:
                completed.set()

        worker = threading.Thread(
            target=run,
            name="harness-{}".format(operation_name.replace(".", "-")),
            daemon=True,
        )
        worker.start()
        if not completed.wait(timeout_seconds):
            raise ExternalCallTimeout("external call timed out; result was abandoned")
        if error:
            raise error[0]
        return result[0]

    def _execution_budget(self) -> ExecutionBudget:
        state, _ = self._require_active_run()
        state = self._tick(state)
        self._active_state = state
        return ExecutionBudget(
            max_tokens=max(0, self.config.token_budget - state.budget.tokens_used),
            time_budget_seconds=max(
                0.0, self.config.time_budget_seconds - state.budget.elapsed_seconds
            ),
        )

    def _external_call(self, operation_name: str, operation: Callable[[], Any]) -> Any:
        state, _ = self._require_active_run()
        state = self._tick(state)
        self._active_state = state
        remaining = self.config.time_budget_seconds - state.budget.elapsed_seconds
        if remaining <= 0:
            raise ExternalCallTimeout("deadline expired before external call")
        try:
            return self._executor(operation, remaining, operation_name)
        except TimeoutError as exc:
            raise ExternalCallTimeout("external call timed out") from exc
        finally:
            current_state, _ = self._require_active_run()
            self._active_state = self._tick(current_state)

    @staticmethod
    def _timeout_error() -> dict[str, str]:
        return {
            "code": "time_budget_exhausted",
            "message": "external call timed out; completion outcome is unknown",
        }

    def _budget_error(self, state: AgentState) -> dict[str, str] | None:
        if state.budget.tool_calls >= self.config.tool_budget:
            return {"code": "budget_exceeded", "message": "Harness tool budget is exhausted"}
        if state.budget.tokens_used >= self.config.token_budget:
            return {"code": "token_budget_exhausted", "message": "Harness token budget is exhausted"}
        if state.budget.elapsed_seconds >= self.config.time_budget_seconds:
            return {"code": "time_budget_exhausted", "message": "Harness time budget is exhausted"}
        return None

    def _record_error(
        self,
        state: AgentState,
        trace: ProcessTrace,
        error: dict[str, str] | None,
    ) -> AgentState:
        if error is None:
            return state
        normalized = {"code": str(error["code"]), "message": str(error.get("message", ""))}
        if normalized in state.errors:
            return state
        state = replace(state, errors=(*state.errors, normalized))
        trace.append(
            self._event(
                state,
                step_id="error.{}".format(len(trace.events) + 1),
                event_type="error",
                errors=(normalized,),
            )
        )
        self._commit(state, trace)
        self._active_state = state
        return state

    def _report(self, state: AgentState, trace: ProcessTrace) -> AgentState:
        verdict = state.final_verdict or Verdict.INCONCLUSIVE
        failed = any(error["code"] in {"agent_output_rejected", "agent_failure"} for error in state.errors)
        status = RunStatus.FAILED if failed else RunStatus.SUCCEEDED
        state = replace(state, final_verdict=verdict, run_status=status)
        if not trace.has_step("report.final"):
            trace.append(
                self._event(
                    state,
                    step_id="report.final",
                    event_type="report",
                    verdict=verdict,
                    errors=state.errors,
                )
            )
        self._commit(state, trace)
        self._active_state = state
        return state

    def _tick(self, state: AgentState) -> AgentState:
        current = self._clock()
        elapsed = max(0.0, current - self._last_tick)
        self._last_tick = current
        if elapsed == 0:
            return state
        return replace(
            state,
            budget=replace(
                state.budget,
                elapsed_seconds=state.budget.elapsed_seconds + elapsed,
            ),
        )

    def _event(
        self,
        state: AgentState,
        *,
        step_id: str,
        event_type: str,
        retrieved: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
        exposed: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
        adopted: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
        hypotheses: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
        tool: dict[str, Any] | None = None,
        evidence: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
        claims: list[dict[str, Any]] | tuple[dict[str, Any], ...] = (),
        verdict: Verdict | None = None,
        token_count: int = 0,
        latency_ms: int = 0,
        errors: tuple[dict[str, str], ...] | list[dict[str, str]] = (),
    ) -> TraceEvent:
        return TraceEvent(
            event_id=step_id,
            step_id=step_id,
            event_type=event_type,
            phase=state.phase,
            run_id=state.run_id,
            task_id=state.task_id,
            condition_id=state.condition_id,
            model_id=self.config.model_id,
            model_hash=self.config.model_hash,
            prompt_hash=self.config.prompt_hash,
            harness_hash=self.config.harness_hash,
            config_hash=state.config_hash,
            source_snapshot_hash=state.source_snapshot_hash,
            knowledge_snapshot_hash=state.knowledge_snapshot_hash,
            retrieved=tuple(retrieved),
            exposed=tuple(exposed),
            adopted=tuple(adopted),
            hypotheses=tuple(hypotheses),
            tool=tool,
            evidence=tuple(evidence),
            claims=tuple(claims),
            verdict=verdict,
            token_count=token_count,
            latency_ms=latency_ms,
            errors=tuple(errors),
        )

    def _commit(self, state: AgentState, trace: ProcessTrace) -> None:
        self._store.commit(state, trace)

    def _result(self, state: AgentState) -> HarnessResult:
        checkpoint_path, trace_path = self._store.paths_for(state.run_id)
        return HarnessResult(
            run_id=state.run_id,
            task_id=state.task_id,
            status=state.run_status,
            verdict=state.final_verdict or Verdict.INCONCLUSIVE,
            trace_path=trace_path,
            checkpoint_path=checkpoint_path,
            errors=state.errors,
        )

