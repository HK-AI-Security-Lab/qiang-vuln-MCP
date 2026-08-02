"""Versioned, agent-safe contracts for the local vulnerability Harness."""

from __future__ import annotations

import json
import math
from dataclasses import asdict, dataclass, field, is_dataclass, replace
from enum import Enum
from hashlib import sha256
from pathlib import Path
from typing import Any, Mapping, Optional, Sequence

from .sanitize import sanitize_trace_value


SCHEMA_VERSION = "1.0"
SUPPORTED_CONDITIONS = frozenset({"C0", "C1", "C2", "C3", "C4"})


class Phase(str, Enum):
    INIT = "INIT"
    INDEX = "INDEX"
    TRIAGE = "TRIAGE"
    ANALYZE = "ANALYZE"
    VERIFY = "VERIFY"
    REPORT = "REPORT"


class RunStatus(str, Enum):
    PENDING = "pending"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    FAILED = "failed"


class Verdict(str, Enum):
    VULNERABLE = "vulnerable"
    PROTECTED = "protected"
    INCONCLUSIVE = "inconclusive"


@dataclass(frozen=True)
class ExecutionBudget:
    """Per-completion provider budget; accepted usage is provider accounting."""

    max_tokens: int
    time_budget_seconds: float

    def __post_init__(self) -> None:
        if (
            not isinstance(self.max_tokens, int)
            or isinstance(self.max_tokens, bool)
            or self.max_tokens < 0
        ):
            raise ValueError("max_tokens must be a non-negative integer")
        if (
            not isinstance(self.time_budget_seconds, (int, float))
            or not math.isfinite(self.time_budget_seconds)
            or self.time_budget_seconds < 0
        ):
            raise ValueError("time_budget_seconds must be finite and non-negative")


@dataclass(frozen=True)
class ProviderUsage:
    """Provider-adapter accounting attestation for one completion."""

    requested_max_tokens: Any
    completion_tokens: Any
    provider_response_hash: Any
    provider_metadata: Mapping[str, Any] = field(default_factory=dict)


@dataclass(frozen=True)
class ProviderExecutionResult:
    """Separates provider accounting from the agent-visible completion payload."""

    agent_output: Mapping[str, Any]
    usage: Optional[ProviderUsage]


@dataclass(frozen=True)
class EvidenceReference:
    """An immutable reference derived by ``HarnessMcpClient`` from MCP output."""

    ref: str
    kind: str
    snapshot_hash: str
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_supported_schema(self.schema_version)
        _nonempty(self.ref, "ref")
        _nonempty(self.kind, "kind")
        _nonempty(self.snapshot_hash, "snapshot_hash")

    def to_dict(self) -> dict[str, str]:
        return {
            "ref": self.ref,
            "kind": self.kind,
            "snapshot_hash": self.snapshot_hash,
            "schema_version": self.schema_version,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "EvidenceReference":
        return cls(
            ref=str(value["ref"]),
            kind=str(value["kind"]),
            snapshot_hash=str(value["snapshot_hash"]),
            schema_version=str(value.get("schema_version", SCHEMA_VERSION)),
        )


@dataclass(frozen=True)
class McpCallIntent:
    """Durable pre-call intent used to prevent external MCP reissue on resume."""

    operation_id: str
    tool_name: str
    arguments_hash: str
    phase: str
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_supported_schema(self.schema_version)
        for name in ("operation_id", "tool_name", "arguments_hash", "phase"):
            _nonempty(getattr(self, name), name)

    def to_dict(self) -> dict[str, str]:
        return {
            "operation_id": self.operation_id,
            "tool_name": self.tool_name,
            "arguments_hash": self.arguments_hash,
            "phase": self.phase,
            "schema_version": self.schema_version,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "McpCallIntent":
        return cls(
            operation_id=str(value["operation_id"]),
            tool_name=str(value["tool_name"]),
            arguments_hash=str(value["arguments_hash"]),
            phase=str(value["phase"]),
            schema_version=str(value.get("schema_version", SCHEMA_VERSION)),
        )


def require_supported_schema(version: str) -> None:
    if not isinstance(version, str) or version.split(".", 1)[0] != SCHEMA_VERSION.split(".", 1)[0]:
        raise ValueError("unsupported schema_version: {}".format(version))


def jsonable(value: Any) -> Any:
    """Produce a deterministic JSON-compatible representation."""

    if isinstance(value, Enum):
        return value.value
    if is_dataclass(value):
        return jsonable(asdict(value))
    if isinstance(value, Path):
        return value.as_posix()
    if isinstance(value, Mapping):
        return {str(key): jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [jsonable(item) for item in value]
    return value


def stable_hash(value: Any) -> str:
    return sha256(
        json.dumps(jsonable(value), ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _nonempty(value: str, field_name: str) -> None:
    if not isinstance(value, str) or not value.strip():
        raise ValueError("{} is required".format(field_name))


@dataclass(frozen=True)
class HarnessConfig:
    """Fixed, hashable configuration shared by every condition run."""

    condition_id: str
    model_id: str
    prompt_hash: str
    harness_hash: str
    source_snapshot_hash: str
    knowledge_snapshot_hash: str
    tool_budget: int
    token_budget: int
    time_budget_seconds: float
    model_hash: str = ""
    mcp_snapshot_hash: str = ""
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_supported_schema(self.schema_version)
        if not self.model_hash:
            object.__setattr__(self, "model_hash", stable_hash({"model_id": self.model_id}))
        if self.condition_id not in SUPPORTED_CONDITIONS:
            raise ValueError("condition_id must be one of C0 through C4")
        for name in (
            "model_id",
            "model_hash",
            "prompt_hash",
            "harness_hash",
            "source_snapshot_hash",
            "knowledge_snapshot_hash",
        ):
            _nonempty(getattr(self, name), name)
        for name in ("tool_budget", "token_budget"):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                raise ValueError("{} must be a non-negative integer".format(name))
        if not isinstance(self.time_budget_seconds, (int, float)) or self.time_budget_seconds < 0:
            raise ValueError("time_budget_seconds must be non-negative")

    def to_dict(self) -> dict[str, Any]:
        return jsonable(self)

    def content_hash(self) -> str:
        return stable_hash(self.to_dict())

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "HarnessConfig":
        return cls(
            condition_id=str(value["condition_id"]),
            model_id=str(value["model_id"]),
            prompt_hash=str(value["prompt_hash"]),
            harness_hash=str(value["harness_hash"]),
            source_snapshot_hash=str(value["source_snapshot_hash"]),
            knowledge_snapshot_hash=str(value["knowledge_snapshot_hash"]),
            tool_budget=int(value["tool_budget"]),
            token_budget=int(value["token_budget"]),
            time_budget_seconds=float(value["time_budget_seconds"]),
            model_hash=str(value.get("model_hash", "")),
            mcp_snapshot_hash=str(value.get("mcp_snapshot_hash", "")),
            schema_version=str(value.get("schema_version", SCHEMA_VERSION)),
        )


@dataclass(frozen=True)
class BudgetState:
    tool_calls: int = 0
    tokens_used: int = 0
    elapsed_seconds: float = 0.0
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_supported_schema(self.schema_version)
        if self.tool_calls < 0 or self.tokens_used < 0 or self.elapsed_seconds < 0:
            raise ValueError("budget usage must be non-negative")

    def to_dict(self) -> dict[str, Any]:
        return jsonable(self)

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "BudgetState":
        return cls(
            tool_calls=int(value.get("tool_calls", 0)),
            tokens_used=int(value.get("tokens_used", 0)),
            elapsed_seconds=float(value.get("elapsed_seconds", 0.0)),
            schema_version=str(value.get("schema_version", SCHEMA_VERSION)),
        )


@dataclass(frozen=True)
class AgentState:
    """Checkpointed state that deliberately excludes benchmark labels."""

    run_id: str
    task_id: str
    task_hash: str
    condition_id: str
    phase: Phase
    run_status: RunStatus
    candidate_queue: tuple[str, ...]
    hypotheses: tuple[dict[str, Any], ...]
    evidence_gaps: tuple[str, ...]
    budget: BudgetState
    config_hash: str
    source_snapshot_hash: str
    knowledge_snapshot_hash: str
    evidence_ledger: tuple[EvidenceReference, ...] = ()
    mcp_snapshot_hash: str = ""
    pending_intents: tuple[McpCallIntent, ...] = ()
    completed_operations: tuple[str, ...] = ()
    checkpoint_sequence: int = 0
    errors: tuple[dict[str, str], ...] = ()
    final_verdict: Optional[Verdict] = None
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_supported_schema(self.schema_version)
        if not isinstance(self.evidence_ledger, (tuple, list)):
            raise ValueError("evidence_ledger must be a sequence")
        object.__setattr__(
            self,
            "evidence_ledger",
            tuple(
                item if isinstance(item, EvidenceReference) else EvidenceReference.from_dict(dict(item))
                for item in self.evidence_ledger
            ),
        )
        if not isinstance(self.pending_intents, (tuple, list)):
            raise ValueError("pending_intents must be a sequence")
        object.__setattr__(
            self,
            "pending_intents",
            tuple(
                item if isinstance(item, McpCallIntent) else McpCallIntent.from_dict(dict(item))
                for item in self.pending_intents
            ),
        )
        if not isinstance(self.completed_operations, (tuple, list)) or not all(
            isinstance(item, str) and item for item in self.completed_operations
        ):
            raise ValueError("completed_operations must be non-empty strings")
        object.__setattr__(self, "completed_operations", tuple(self.completed_operations))
        if self.mcp_snapshot_hash:
            object.__setattr__(
                self,
                "mcp_snapshot_hash",
                sanitize_trace_value(self.mcp_snapshot_hash),
            )
        for name in ("hypotheses", "errors"):
            value = sanitize_trace_value(getattr(self, name))
            if not isinstance(value, list):
                raise ValueError("{} must be a sequence".format(name))
            object.__setattr__(self, name, tuple(dict(item) for item in value))
        for name in (
            "run_id",
            "task_id",
            "task_hash",
            "condition_id",
            "config_hash",
            "source_snapshot_hash",
            "knowledge_snapshot_hash",
        ):
            _nonempty(getattr(self, name), name)
        if self.condition_id not in SUPPORTED_CONDITIONS:
            raise ValueError("invalid condition_id")
        if self.checkpoint_sequence < 0:
            raise ValueError("checkpoint_sequence must be non-negative")

    @classmethod
    def create(
        cls,
        *,
        run_id: str,
        task_id: str,
        config: HarnessConfig,
        task_hash: str = "unbound-task",
    ) -> "AgentState":
        return cls(
            run_id=run_id,
            task_id=task_id,
            task_hash=task_hash,
            condition_id=config.condition_id,
            phase=Phase.INIT,
            run_status=RunStatus.PENDING,
            candidate_queue=(),
            hypotheses=(),
            evidence_gaps=(),
            budget=BudgetState(),
            config_hash=config.content_hash(),
            source_snapshot_hash=config.source_snapshot_hash,
            knowledge_snapshot_hash=config.knowledge_snapshot_hash,
            evidence_ledger=(),
            mcp_snapshot_hash=config.mcp_snapshot_hash,
            pending_intents=(),
            completed_operations=(),
        )

    def with_run_status(self, status: RunStatus) -> "AgentState":
        return replace(self, run_status=RunStatus(status))

    def to_dict(self) -> dict[str, Any]:
        return jsonable(self)

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "AgentState":
        return cls(
            run_id=str(value["run_id"]),
            task_id=str(value["task_id"]),
            task_hash=str(value["task_hash"]),
            condition_id=str(value["condition_id"]),
            phase=Phase(str(value["phase"])),
            run_status=RunStatus(str(value["run_status"])),
            candidate_queue=tuple(str(item) for item in value.get("candidate_queue", [])),
            hypotheses=tuple(dict(item) for item in value.get("hypotheses", [])),
            evidence_gaps=tuple(str(item) for item in value.get("evidence_gaps", [])),
            budget=BudgetState.from_dict(dict(value.get("budget", {}))),
            config_hash=str(value["config_hash"]),
            source_snapshot_hash=str(value["source_snapshot_hash"]),
            knowledge_snapshot_hash=str(value["knowledge_snapshot_hash"]),
            evidence_ledger=tuple(
                EvidenceReference.from_dict(dict(item)) for item in value.get("evidence_ledger", [])
            ),
            mcp_snapshot_hash=str(value.get("mcp_snapshot_hash", "")),
            pending_intents=tuple(
                McpCallIntent.from_dict(dict(item)) for item in value.get("pending_intents", [])
            ),
            completed_operations=tuple(str(item) for item in value.get("completed_operations", [])),
            checkpoint_sequence=int(value.get("checkpoint_sequence", 0)),
            errors=tuple(dict(item) for item in value.get("errors", [])),
            final_verdict=(
                Verdict(str(value["final_verdict"])) if value.get("final_verdict") is not None else None
            ),
            schema_version=str(value.get("schema_version", SCHEMA_VERSION)),
        )


@dataclass(frozen=True)
class TraceEvent:
    """An append-only event with all data needed to audit a decision."""

    event_id: str
    step_id: str
    event_type: str
    phase: Phase
    run_id: str
    task_id: str
    condition_id: str
    model_id: str
    prompt_hash: str
    harness_hash: str
    config_hash: str
    source_snapshot_hash: str
    knowledge_snapshot_hash: str
    retrieved: tuple[dict[str, Any], ...] = ()
    exposed: tuple[dict[str, Any], ...] = ()
    adopted: tuple[dict[str, Any], ...] = ()
    hypotheses: tuple[dict[str, Any], ...] = ()
    tool: Optional[dict[str, Any]] = None
    evidence: tuple[dict[str, Any], ...] = ()
    claims: tuple[dict[str, Any], ...] = ()
    verdict: Optional[Verdict] = None
    token_count: int = 0
    latency_ms: int = 0
    errors: tuple[dict[str, str], ...] = ()
    model_hash: str = ""
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_supported_schema(self.schema_version)
        for name in (
            "event_id",
            "step_id",
            "event_type",
            "run_id",
            "task_id",
            "condition_id",
            "model_id",
            "model_hash",
            "prompt_hash",
            "harness_hash",
            "config_hash",
            "source_snapshot_hash",
            "knowledge_snapshot_hash",
        ):
            object.__setattr__(self, name, sanitize_trace_value(getattr(self, name)))
        if not self.model_hash:
            object.__setattr__(self, "model_hash", stable_hash({"model_id": self.model_id}))
        for name in ("retrieved", "exposed", "adopted", "hypotheses", "evidence", "claims", "errors"):
            value = sanitize_trace_value(getattr(self, name))
            if not isinstance(value, (list, tuple)):
                raise ValueError("{} must be a sequence".format(name))
            object.__setattr__(self, name, tuple(dict(item) for item in value))
        if self.tool is not None:
            tool = sanitize_trace_value(self.tool)
            if not isinstance(tool, Mapping):
                raise ValueError("tool must be an object")
            object.__setattr__(self, "tool", dict(tool))
        for name in (
            "event_id",
            "step_id",
            "event_type",
            "run_id",
            "task_id",
            "condition_id",
            "model_id",
            "model_hash",
            "prompt_hash",
            "harness_hash",
            "config_hash",
            "source_snapshot_hash",
            "knowledge_snapshot_hash",
        ):
            _nonempty(getattr(self, name), name)
        if self.token_count < 0 or self.latency_ms < 0:
            raise ValueError("trace resource counters must be non-negative")

    def to_dict(self) -> dict[str, Any]:
        return jsonable(self)

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "TraceEvent":
        return cls(
            event_id=str(value["event_id"]),
            step_id=str(value["step_id"]),
            event_type=str(value["event_type"]),
            phase=Phase(str(value["phase"])),
            run_id=str(value["run_id"]),
            task_id=str(value["task_id"]),
            condition_id=str(value["condition_id"]),
            model_id=str(value["model_id"]),
            prompt_hash=str(value["prompt_hash"]),
            harness_hash=str(value["harness_hash"]),
            config_hash=str(value["config_hash"]),
            source_snapshot_hash=str(value["source_snapshot_hash"]),
            knowledge_snapshot_hash=str(value["knowledge_snapshot_hash"]),
            retrieved=tuple(dict(item) for item in value.get("retrieved", [])),
            exposed=tuple(dict(item) for item in value.get("exposed", [])),
            adopted=tuple(dict(item) for item in value.get("adopted", [])),
            hypotheses=tuple(dict(item) for item in value.get("hypotheses", [])),
            tool=dict(value["tool"]) if value.get("tool") is not None else None,
            evidence=tuple(dict(item) for item in value.get("evidence", [])),
            claims=tuple(dict(item) for item in value.get("claims", [])),
            verdict=Verdict(str(value["verdict"])) if value.get("verdict") is not None else None,
            token_count=int(value.get("token_count", 0)),
            latency_ms=int(value.get("latency_ms", 0)),
            errors=tuple(dict(item) for item in value.get("errors", [])),
            model_hash=str(value.get("model_hash", "")),
            schema_version=str(value.get("schema_version", SCHEMA_VERSION)),
        )


@dataclass
class ProcessTrace:
    """Metadata plus ordered events, persisted as JSONL by ``CheckpointStore``."""

    run_id: str
    task_id: str
    condition_id: str
    model_id: str
    prompt_hash: str
    harness_hash: str
    config_hash: str
    source_snapshot_hash: str
    knowledge_snapshot_hash: str
    model_hash: str = ""
    events: list[TraceEvent] = field(default_factory=list)
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_supported_schema(self.schema_version)
        for name in (
            "run_id",
            "task_id",
            "condition_id",
            "model_id",
            "model_hash",
            "prompt_hash",
            "harness_hash",
            "config_hash",
            "source_snapshot_hash",
            "knowledge_snapshot_hash",
        ):
            setattr(self, name, sanitize_trace_value(getattr(self, name)))
        if not self.model_hash:
            self.model_hash = stable_hash({"model_id": self.model_id})
        for name in (
            "run_id",
            "task_id",
            "condition_id",
            "model_id",
            "prompt_hash",
            "harness_hash",
            "config_hash",
            "source_snapshot_hash",
            "knowledge_snapshot_hash",
        ):
            _nonempty(getattr(self, name), name)

    @classmethod
    def create(cls, *, run_id: str, task_id: str, config: HarnessConfig) -> "ProcessTrace":
        return cls(
            run_id=run_id,
            task_id=task_id,
            condition_id=config.condition_id,
            model_id=config.model_id,
            model_hash=config.model_hash,
            prompt_hash=config.prompt_hash,
            harness_hash=config.harness_hash,
            config_hash=config.content_hash(),
            source_snapshot_hash=config.source_snapshot_hash,
            knowledge_snapshot_hash=config.knowledge_snapshot_hash,
        )

    def append(self, event: TraceEvent) -> None:
        if not isinstance(event, TraceEvent):
            raise TypeError("trace event must be a TraceEvent")
        expected = (
            self.run_id,
            self.task_id,
            self.condition_id,
            self.model_id,
            self.model_hash,
            self.prompt_hash,
            self.harness_hash,
            self.config_hash,
            self.source_snapshot_hash,
            self.knowledge_snapshot_hash,
        )
        actual = (
            event.run_id,
            event.task_id,
            event.condition_id,
            event.model_id,
            event.model_hash,
            event.prompt_hash,
            event.harness_hash,
            event.config_hash,
            event.source_snapshot_hash,
            event.knowledge_snapshot_hash,
        )
        if expected != actual:
            raise ValueError("trace event metadata does not match its ProcessTrace")
        if any(previous.event_id == event.event_id or previous.step_id == event.step_id for previous in self.events):
            raise ValueError("duplicate trace event or step id")
        self.events.append(event)

    def has_step(self, step_id: str) -> bool:
        return any(event.step_id == step_id for event in self.events)

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "run_id": self.run_id,
            "task_id": self.task_id,
            "condition_id": self.condition_id,
            "model_id": self.model_id,
            "model_hash": self.model_hash,
            "prompt_hash": self.prompt_hash,
            "harness_hash": self.harness_hash,
            "config_hash": self.config_hash,
            "source_snapshot_hash": self.source_snapshot_hash,
            "knowledge_snapshot_hash": self.knowledge_snapshot_hash,
            "events": [event.to_dict() for event in self.events],
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "ProcessTrace":
        trace = cls(
            run_id=str(value["run_id"]),
            task_id=str(value["task_id"]),
            condition_id=str(value["condition_id"]),
            model_id=str(value["model_id"]),
            model_hash=str(value.get("model_hash", "")),
            prompt_hash=str(value["prompt_hash"]),
            harness_hash=str(value["harness_hash"]),
            config_hash=str(value["config_hash"]),
            source_snapshot_hash=str(value["source_snapshot_hash"]),
            knowledge_snapshot_hash=str(value["knowledge_snapshot_hash"]),
            schema_version=str(value.get("schema_version", SCHEMA_VERSION)),
        )
        for raw_event in value.get("events", []):
            trace.append(TraceEvent.from_dict(dict(raw_event)))
        return trace

    def to_jsonl(self) -> str:
        lines = [
            json.dumps(event.to_dict(), ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            for event in self.events
        ]
        return "{}\n".format("\n".join(lines)) if lines else ""

    @classmethod
    def from_events(
        cls,
        *,
        run_id: str,
        task_id: str,
        config: HarnessConfig,
        events: Sequence[TraceEvent],
    ) -> "ProcessTrace":
        trace = cls.create(run_id=run_id, task_id=task_id, config=config)
        for event in events:
            trace.append(event)
        return trace


@dataclass(frozen=True)
class HarnessResult:
    run_id: str
    task_id: str
    status: RunStatus
    verdict: Verdict
    trace_path: Path
    checkpoint_path: Path
    errors: tuple[dict[str, str], ...] = ()
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        require_supported_schema(self.schema_version)
        errors = sanitize_trace_value(self.errors)
        if not isinstance(errors, list):
            raise ValueError("errors must be a sequence")
        object.__setattr__(self, "errors", tuple(dict(item) for item in errors))
        _nonempty(self.run_id, "run_id")
        _nonempty(self.task_id, "task_id")

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "run_id": self.run_id,
            "task_id": self.task_id,
            "status": self.status.value,
            "verdict": self.verdict.value,
            "trace_path": self.trace_path.as_posix(),
            "checkpoint_path": self.checkpoint_path.as_posix(),
            "errors": [dict(item) for item in self.errors],
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "HarnessResult":
        return cls(
            run_id=str(value["run_id"]),
            task_id=str(value["task_id"]),
            status=RunStatus(str(value["status"])),
            verdict=Verdict(str(value["verdict"])),
            trace_path=Path(str(value["trace_path"])),
            checkpoint_path=Path(str(value["checkpoint_path"])),
            errors=tuple(dict(item) for item in value.get("errors", [])),
            schema_version=str(value.get("schema_version", SCHEMA_VERSION)),
        )

