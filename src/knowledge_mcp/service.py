"""Protocol-neutral, capability-enforced Knowledge MCP service."""

from __future__ import annotations

import json
import re
import unicodedata
import uuid
from dataclasses import asdict, dataclass
from hashlib import sha256
from pathlib import Path
from typing import Any, Callable, Iterator, Mapping, Optional

from code_knowledge.legacy import (
    CodeGraph,
    GitCommandRunner,
    ProviderError,
    SourceRootViolation,
    SubprocessGitCommandRunner,
)
from code_knowledge.source_access import (
    SourceBudgetExceeded,
    SourceSnapshot,
    SourceSnapshotMismatch,
    capture_source_snapshot,
    repository_identity,
)
from knowledge.contracts import CanonicalKnowledgeCard, jsonable
from knowledge.store import CanonicalStore


SCHEMA_VERSION = "1.0"
ERROR_CODES = {
    "invalid_input",
    "policy_denied",
    "not_found",
    "snapshot_mismatch",
    "budget_exceeded",
    "provider_failure",
    "internal_error",
}
_AGENT_TOOLS = {
    "C0": {"read_source_file"},
    "C1": {"read_source_file", "read_function", "get_call_graph"},
    "C2": {"read_source_file", "search_knowledge", "get_knowledge_card"},
    "C3": {"read_source_file", "retrieve_for_state"},
    "C4": {"read_source_file", "retrieve_for_state"},
}
_MANAGEMENT_TOOLS = {
    "ingest_wiki",
    "index_repository",
    "get_ingestion_status",
    "get_manifest",
}
_COMPATIBILITY_TOOLS = {"query_rules", "query_cases", "query_rag", "broker_match"}
_READ_TOOLS = {
    "read_source_file",
    "read_function",
    "get_call_graph",
    "search_knowledge",
    "get_knowledge_card",
    "retrieve_for_state",
}
_ALL_TOOLS = _MANAGEMENT_TOOLS | _COMPATIBILITY_TOOLS | _READ_TOOLS
_RUN_SNAPSHOT_TOOLS = {
    "read_source_file",
    "read_function",
    "get_call_graph",
    "search_knowledge",
    "get_knowledge_card",
    "retrieve_for_state",
}


class McpToolError(ValueError):
    def __init__(self, code: str, message: str) -> None:
        if code not in ERROR_CODES:
            raise ValueError("unsupported MCP error code")
        self.code, self.message = code, message
        super().__init__(message)


@dataclass(frozen=True)
class McpSecurityLimits:
    """Resource ceilings enforced by the service before tool dispatch."""

    max_file_bytes: int = 1 * 1024 * 1024
    max_visible_files: int = 10_000
    max_visible_tree_bytes: int = 64 * 1024 * 1024
    max_visible_directories: int = 10_000
    max_visible_depth: int = 64
    max_graph_depth: int = 8
    max_graph_nodes: int = 256
    max_top_k: int = 20
    max_response_bytes: int = 1 * 1024 * 1024
    max_knowledge_file_bytes: int = 16 * 1024 * 1024
    max_knowledge_cards: int = 10_000
    max_knowledge_line_bytes: int = 1 * 1024 * 1024
    max_knowledge_card_bytes: int = 1 * 1024 * 1024
    max_knowledge_query_bytes: int = 8 * 1024
    max_gated_decision_summaries: int = 256

    def __post_init__(self) -> None:
        for field_name, value in vars(self).items():
            if not isinstance(value, int) or isinstance(value, bool) or value < 1:
                raise ValueError("{} must be a positive integer".format(field_name))


@dataclass(frozen=True)
class CapabilityContext:
    run_id: str
    condition_id: str
    capability: str = "agent"
    tool_budget: Optional[int] = None
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        if not self.run_id or not self.condition_id:
            raise ValueError("run_id and condition_id are required")
        if self.capability not in {"agent", "controller", "compatibility"}:
            raise ValueError("invalid capability")
        if self.tool_budget is not None and (
            not isinstance(self.tool_budget, int)
            or isinstance(self.tool_budget, bool)
            or self.tool_budget < 0
        ):
            raise ValueError("tool_budget must be a non-negative integer or None")
        if (
            not isinstance(self.schema_version, str)
            or self.schema_version.split(".", 1)[0] != SCHEMA_VERSION.split(".", 1)[0]
        ):
            raise ValueError("unsupported CapabilityContext schema_version")

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "CapabilityContext":
        if "schema_version" not in value:
            raise ValueError("CapabilityContext schema_version is required")
        return cls(
            run_id=str(value.get("run_id", "")),
            condition_id=str(value.get("condition_id", "")),
            capability=str(value.get("capability", "agent")),
            tool_budget=value.get("tool_budget"),
            schema_version=str(value["schema_version"]),
        )


def _stable_hash(value: Any) -> str:
    return sha256(
        json.dumps(jsonable(value), ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )
    ).hexdigest()


def _tokens(value: Any) -> set[str]:
    return set(re.findall(r"[a-z0-9_]+", unicodedata.normalize("NFKC", str(value)).casefold()))


def _normalized_phrase(value: Any) -> str:
    return " ".join(sorted(_tokens(value)))


def _assignment(value: Any) -> tuple[str, str] | None:
    normalized = unicodedata.normalize("NFKC", str(value)).casefold().strip()
    match = re.fullmatch(r"([a-z0-9_.-]+)\s*(?:=|:)\s*([a-z0-9_.-]+)", normalized)
    if not match:
        return None
    return _normalized_phrase(match.group(1)), _normalized_phrase(match.group(2))


def _facts(value: Any) -> list[str]:
    if isinstance(value, Mapping):
        return ["{}={}".format(key, item) for key, item in value.items()]
    if isinstance(value, list) and all(isinstance(item, (str, int, float, bool)) for item in value):
        return [str(item) for item in value]
    if isinstance(value, (str, int, float, bool)):
        return [str(value)]
    if value is None:
        return []
    raise McpToolError("invalid_input", "state facts must be scalar values")


def _card_dict(card: CanonicalKnowledgeCard) -> dict[str, Any]:
    return jsonable(asdict(card))


class KnowledgeMcpService:
    """Implements server-side C0-C4 policy independent of callers' prompts."""

    tool_names = tuple(sorted(_ALL_TOOLS))

    def __init__(
        self,
        *,
        agent_visible_root: Path,
        code_graph: Optional[CodeGraph] = None,
        canonical_store: Optional[CanonicalStore] = None,
        contexts: Optional[Mapping[tuple[str, str], CapabilityContext]] = None,
        legacy_store: Any = None,
        broker_matcher: Optional[Callable[[Mapping[str, Any]], Any]] = None,
        ingest_wiki: Optional[Callable[[Mapping[str, Any]], Any]] = None,
        index_repository: Optional[Callable[[Mapping[str, Any]], Any]] = None,
        get_ingestion_status: Optional[Callable[[Mapping[str, Any]], Any]] = None,
        git_runner: Optional[GitCommandRunner] = None,
        security_limits: Optional[McpSecurityLimits] = None,
    ) -> None:
        self.agent_visible_root = Path(agent_visible_root).resolve(strict=True)
        self.code_graph, self.canonical_store = code_graph, canonical_store
        self._git_runner = git_runner or SubprocessGitCommandRunner()
        self.security_limits = security_limits or McpSecurityLimits()
        self._visible_source_snapshot: Optional[SourceSnapshot] = None
        self._source_budget_error: Optional[SourceBudgetExceeded] = None
        try:
            self._visible_source_snapshot = capture_source_snapshot(
                self.agent_visible_root,
                max_file_bytes=self.security_limits.max_file_bytes,
                max_visible_files=self.security_limits.max_visible_files,
                max_tree_bytes=self.security_limits.max_visible_tree_bytes,
                max_directories=self.security_limits.max_visible_directories,
                max_depth=self.security_limits.max_visible_depth,
            )
        except SourceBudgetExceeded as exc:
            self._source_budget_error = exc
        self._validate_code_graph_provenance()
        self._contexts = dict(contexts or {})
        for key, registered in self._contexts.items():
            if not isinstance(registered, CapabilityContext) or key != (
                registered.run_id,
                registered.condition_id,
            ):
                raise ValueError("contexts must be keyed by registered run_id and condition_id")
        self.legacy_store, self.broker_matcher = legacy_store, broker_matcher
        self._handlers = {
            "ingest_wiki": ingest_wiki,
            "index_repository": index_repository,
            "get_ingestion_status": get_ingestion_status,
        }
        self._budgets: dict[tuple[str, str], int] = {}
        self._jobs: dict[str, Any] = {}
        self._run_snapshots: dict[tuple[str, str], str] = {}

    def _validate_code_graph_provenance(self) -> None:
        graph = self.code_graph
        if graph is None:
            return
        if not graph.repository_identity:
            raise ValueError("CodeGraph repository identity is required")
        if not graph.source_snapshot_hash:
            raise ValueError("CodeGraph source snapshot is required")
        if self._source_budget_error is not None:
            return
        if self._visible_source_snapshot is None:
            raise ValueError("agent-visible source snapshot is unavailable")
        try:
            top_level = Path(
                self._git_runner.run(
                    ("git", "rev-parse", "--show-toplevel"),
                    self.agent_visible_root,
                ).strip()
            ).resolve(strict=True)
            actual_commit = self._git_runner.run(
                ("git", "rev-parse", "HEAD"),
                self.agent_visible_root,
            ).strip()
        except Exception as exc:
            raise ValueError("unable to validate CodeGraph provenance") from exc
        if top_level != self.agent_visible_root:
            raise ValueError("agent-visible root must be the repository top-level")
        if repository_identity(top_level) != graph.repository_identity:
            raise ValueError("CodeGraph repository identity does not match agent-visible root")
        if actual_commit != graph.source_commit:
            raise ValueError("CodeGraph source_commit does not match agent-visible root")
        if self._visible_source_snapshot.content_hash != graph.source_snapshot_hash:
            raise ValueError("CodeGraph source snapshot does not match agent-visible root")

    def _ensure_source_snapshot(self) -> SourceSnapshot:
        if self._source_budget_error is not None:
            raise self._source_budget_error
        if self._visible_source_snapshot is None:
            raise SourceSnapshotMismatch("agent-visible source snapshot is unavailable")
        self._visible_source_snapshot.verify_metadata()
        return self._visible_source_snapshot

    def call_tool(
        self,
        tool_name: Any,
        arguments: Optional[Mapping[str, Any]] = None,
        context: Optional[CapabilityContext] = None,
    ) -> dict[str, Any]:
        request_id = str(uuid.uuid4())
        safe_tool_name = tool_name if type(tool_name) is str else ""
        try:
            snapshot_hash = self._code_snapshot_hash() or self._knowledge_snapshot_hash()
        except McpToolError:
            snapshot_hash = _stable_hash({"knowledge": "over-configured-budget"})
        run_snapshot_hash: Optional[str] = None
        try:
            if type(tool_name) is not str or tool_name not in _ALL_TOOLS:
                raise McpToolError("invalid_input", "unknown tool")
            if arguments is None:
                arguments = {}
            if not isinstance(arguments, Mapping):
                raise McpToolError("invalid_input", "tool arguments must be an object")
            arguments = dict(arguments)
            request_id = self._request_id(arguments.pop("request_id", request_id))
            capability = self._resolve_context(context)
            self._ensure_source_snapshot()
            snapshot_hash = self._snapshot_for(tool_name)
            # Tool snapshot remains data provenance. The run snapshot is a
            # separate combined identity that Harness clients pin across tools.
            run_snapshot_hash = self._run_snapshot_hash()
            if arguments.get("snapshot_hash") not in {None, snapshot_hash}:
                raise McpToolError("snapshot_mismatch", "requested snapshot is not active")
            arguments.pop("snapshot_hash", None)
            self._authorize(tool_name, arguments, capability)
            run_snapshot = self._verify_run_snapshot(tool_name, capability)
            if run_snapshot is not None:
                run_snapshot_hash = run_snapshot
                self._run_snapshots.setdefault(
                    (capability.run_id, capability.condition_id), run_snapshot
                )
            self._consume_budget(capability)
            result = self._dispatch(tool_name, arguments)
            return self._envelope(
                request_id,
                snapshot_hash,
                result=result,
                run_snapshot_hash=run_snapshot_hash,
            )
        except McpToolError as exc:
            return self._envelope(request_id, snapshot_hash, error={"code": exc.code, "message": exc.message})
        except ProviderError as exc:
            return self._envelope(
                request_id,
                snapshot_hash,
                error={"code": "provider_failure", "message": self._safe_provider_reason(exc)},
            )
        except SourceBudgetExceeded as exc:
            return self._envelope(
                request_id,
                snapshot_hash,
                error={"code": "budget_exceeded", "message": str(exc)},
            )
        except SourceSnapshotMismatch:
            try:
                snapshot_hash = self._current_snapshot_for(safe_tool_name)
            except (McpToolError, SourceBudgetExceeded, SourceRootViolation, SourceSnapshotMismatch):
                pass
            return self._envelope(
                request_id,
                snapshot_hash,
                error={"code": "snapshot_mismatch", "message": "agent-visible source snapshot changed"},
            )
        except SourceRootViolation:
            return self._envelope(
                request_id,
                snapshot_hash,
                error={"code": "policy_denied", "message": "source path is outside agent-visible root"},
            )
        except (FileNotFoundError, KeyError):
            return self._envelope(
                request_id,
                snapshot_hash,
                error={"code": "not_found", "message": "requested resource was not found"},
            )
        except ValueError as exc:
            return self._envelope(
                request_id,
                snapshot_hash,
                error={"code": "invalid_input", "message": str(exc)},
            )
        except Exception:
            return self._envelope(
                request_id,
                snapshot_hash,
                error={"code": "internal_error", "message": "internal service error"},
            )

    @staticmethod
    def _request_id(value: Any) -> str:
        if not isinstance(value, str) or not value.strip():
            raise McpToolError("invalid_input", "request_id must be a non-empty string")
        return value

    @staticmethod
    def _safe_provider_reason(error: ProviderError) -> str:
        """Retain actionable provider detail without exposing local path values."""

        reason = str(error).splitlines()[0].strip()
        reason = re.sub(r"(?:[A-Za-z]:[\\/]|/)[^\s:]+", "<path>", reason)
        return reason[:512] or "static provider failed"

    def _resolve_context(self, context: Optional[CapabilityContext]) -> CapabilityContext:
        if not isinstance(context, CapabilityContext):
            raise McpToolError("policy_denied", "server-issued capability is required")
        registered = self._contexts.get((context.run_id, context.condition_id))
        if registered is None or context is not registered:
            raise McpToolError("policy_denied", "capability is not registered for this run")
        return registered

    def _authorize(
        self, tool_name: str, arguments: Mapping[str, Any], context: CapabilityContext
    ) -> None:
        if context.capability == "controller":
            return
        if context.capability == "compatibility":
            if tool_name not in _COMPATIBILITY_TOOLS:
                raise McpToolError("policy_denied", "tool is unavailable to compatibility clients")
            return
        if tool_name not in _AGENT_TOOLS.get(context.condition_id, set()):
            raise McpToolError("policy_denied", "tool is not allowed for this condition")
        if tool_name == "retrieve_for_state":
            mode = "ungated" if context.condition_id == "C3" else "gated"
            if arguments.get("routing_mode") != mode:
                raise McpToolError("policy_denied", "routing_mode is not allowed for this condition")

    def _consume_budget(self, context: CapabilityContext) -> None:
        if context.tool_budget is None:
            return
        key = (context.run_id, context.condition_id)
        remaining = self._budgets.setdefault(key, context.tool_budget)
        if remaining < 1:
            raise McpToolError("budget_exceeded", "tool budget is exhausted")
        self._budgets[key] = remaining - 1

    def _verify_run_snapshot(
        self, tool_name: str, context: CapabilityContext
    ) -> Optional[str]:
        if tool_name not in _RUN_SNAPSHOT_TOOLS:
            return None
        current = self._run_snapshot_hash()
        key = (context.run_id, context.condition_id)
        pinned = self._run_snapshots.get(key)
        if pinned is not None and pinned != current:
            raise McpToolError(
                "snapshot_mismatch",
                "run is pinned to a different agent-visible code snapshot",
            )
        return current

    def _dispatch(self, tool_name: str, arguments: Mapping[str, Any]) -> Any:
        handlers = {
            "read_source_file": self._read_source,
            "read_function": self._read_function,
            "get_call_graph": self._call_graph,
            "search_knowledge": self._search,
            "get_knowledge_card": self._get_card,
            "retrieve_for_state": self._retrieve,
            "get_manifest": self._manifest,
            "query_rules": self._query_rules,
            "query_cases": self._query_cases,
            "query_rag": self._query_rag,
            "broker_match": self._broker,
        }
        if tool_name in self._handlers:
            return self._management(tool_name, arguments)
        return handlers[tool_name](arguments)

    @staticmethod
    def _nonempty(arguments: Mapping[str, Any], key: str) -> str:
        value = arguments.get(key)
        if not isinstance(value, str) or not value.strip():
            raise McpToolError("invalid_input", "{} must be a non-empty string".format(key))
        return value

    def _integer(
        self,
        arguments: Mapping[str, Any],
        key: str,
        default: int,
        minimum: int,
        maximum: Optional[int] = None,
    ) -> int:
        value = arguments.get(key, default)
        if not isinstance(value, int) or isinstance(value, bool) or value < minimum:
            raise McpToolError("invalid_input", "{} is out of range".format(key))
        limit = self.security_limits.max_top_k if maximum is None else maximum
        if value > limit:
            raise McpToolError("budget_exceeded", "{} exceeds the configured limit".format(key))
        return value

    def _knowledge_query(self, query: str) -> str:
        if len(query.encode("utf-8")) > self.security_limits.max_knowledge_query_bytes:
            raise McpToolError("budget_exceeded", "knowledge query exceeds the configured size limit")
        return query

    def _graph(self) -> CodeGraph:
        if self.code_graph is None:
            raise McpToolError("provider_failure", "CodeGraph is unavailable")
        return self.code_graph

    def _read_source(self, arguments: Mapping[str, Any]) -> dict[str, Any]:
        path = self._nonempty(arguments, "path")
        return {
            "content": self._ensure_source_snapshot().read_text(
                path,
                max_file_bytes=self.security_limits.max_file_bytes,
            ),
            "provenance": {"path": path, "snapshot_hash": self._snapshot_for("read_source_file")},
        }

    def _read_function(self, arguments: Mapping[str, Any]) -> dict[str, Any]:
        return {"entity": self._graph().read_function(self._nonempty(arguments, "entity_id"))}

    def _call_graph(self, arguments: Mapping[str, Any]) -> dict[str, Any]:
        return self._graph().get_call_graph(
            self._nonempty(arguments, "entity_id"),
            direction=str(arguments.get("direction", "forward")),
            depth=self._integer(
                arguments,
                "depth",
                1,
                0,
                self.security_limits.max_graph_depth,
            ),
            node_limit=self._integer(
                arguments,
                "node_limit",
                50,
                1,
                self.security_limits.max_graph_nodes,
            ),
        )

    def _iter_cards(self) -> Iterator[CanonicalKnowledgeCard]:
        """Stream accepted JSONL cards while enforcing every storage ceiling."""
        if self.canonical_store is None:
            return
        path = self.canonical_store.cards_dir / "accepted.jsonl"
        if not path.exists():
            return
        try:
            if path.stat().st_size > self.security_limits.max_knowledge_file_bytes:
                raise McpToolError("budget_exceeded", "accepted knowledge file exceeds the configured limit")
            with path.open("rb") as handle:
                count = 0
                while True:
                    line = handle.readline(self.security_limits.max_knowledge_line_bytes + 1)
                    if not line:
                        return
                    if len(line) > self.security_limits.max_knowledge_line_bytes:
                        raise McpToolError(
                            "budget_exceeded", "accepted knowledge line exceeds the configured limit"
                        )
                    if not line.strip():
                        continue
                    if count >= self.security_limits.max_knowledge_cards:
                        raise McpToolError(
                            "budget_exceeded", "accepted knowledge card count exceeds the configured limit"
                        )
                    card_bytes = line.rstrip(b"\r\n")
                    if len(card_bytes) > self.security_limits.max_knowledge_card_bytes:
                        raise McpToolError(
                            "budget_exceeded", "accepted knowledge card exceeds the configured limit"
                        )
                    count += 1
                    yield CanonicalKnowledgeCard.from_dict(json.loads(card_bytes.decode("utf-8")))
        except OSError as exc:
            raise McpToolError("provider_failure", "accepted knowledge store is unavailable") from exc

    def _ranked_cards(
        self,
        query: str,
        cards: Iterator[CanonicalKnowledgeCard],
        top_k: int,
    ) -> list[tuple[CanonicalKnowledgeCard, list[str]]]:
        query_tokens = _tokens(query)
        scored: list[tuple[int, str, CanonicalKnowledgeCard, list[str]]] = []
        for card in cards:
            text = " ".join(
                [
                    card.statement,
                    " ".join(card.applicability),
                    " ".join(card.invalid_when),
                    " ".join(card.evidence_required),
                    " ".join(card.recommended_actions),
                ]
            )
            overlap = sorted(query_tokens & _tokens(text))
            if overlap:
                scored.append((len(overlap), card.card_id, card, overlap))
                scored.sort(key=lambda item: (-item[0], item[1]))
                del scored[top_k:]
        return [(card, overlap) for _, _, card, overlap in scored[:top_k]]

    @staticmethod
    def _card_result(
        card: CanonicalKnowledgeCard,
        overlap: list[str],
        decision: Mapping[str, Any],
    ) -> dict[str, Any]:
        return {
            "card_id": card.card_id,
            "statement": card.statement,
            "knowledge_type": card.knowledge_type,
            "confidence": card.confidence,
            "applicability": list(card.applicability),
            "invalid_when": list(card.invalid_when),
            "source_refs": [jsonable(asdict(ref)) for ref in card.source_refs],
            "matching_reason": "keyword overlap: {}".format(", ".join(overlap)),
            "gated_decision": dict(decision),
            "provenance": {"schema_version": card.schema_version},
        }

    def _rank_cards(
        self,
        query: str,
        cards: Iterator[CanonicalKnowledgeCard],
        top_k: int,
        decision_for: Optional[Callable[[CanonicalKnowledgeCard], Mapping[str, Any]]] = None,
    ) -> list[dict[str, Any]]:
        ranked = self._ranked_cards(query, cards, top_k)
        return [
            self._card_result(
                card,
                overlap,
                (
                    decision_for(card)
                    if decision_for is not None
                    else {
                        "included": True,
                        "reason": "ungated routing does not apply state facts",
                    }
                ),
            )
            for card, overlap in ranked
        ]

    def _search(self, arguments: Mapping[str, Any]) -> dict[str, Any]:
        if arguments.get("quality_status", "accepted") != "accepted":
            raise McpToolError("policy_denied", "only accepted knowledge cards are queryable")
        query = self._knowledge_query(self._nonempty(arguments, "query"))
        return {
            "cards": self._rank_cards(
                query,
                self._iter_cards(),
                self._integer(arguments, "top_k", 5, 1),
            )
        }

    def _get_card(self, arguments: Mapping[str, Any]) -> dict[str, Any]:
        if arguments.get("quality_status", "accepted") != "accepted":
            raise McpToolError("policy_denied", "only accepted knowledge cards are queryable")
        card_id = self._nonempty(arguments, "card_id")
        for card in self._iter_cards():
            if card.card_id == card_id:
                return {
                    "card": _card_dict(card),
                    "provenance": {"source_refs": [jsonable(asdict(ref)) for ref in card.source_refs]},
                }
        raise McpToolError("not_found", "knowledge card was not found")

    def _retrieve(self, arguments: Mapping[str, Any]) -> dict[str, Any]:
        mode = arguments.get("routing_mode")
        if mode not in {"ungated", "gated"}:
            raise McpToolError("invalid_input", "routing_mode must be ungated or gated")
        state = arguments.get("state")
        if not isinstance(state, Mapping):
            raise McpToolError("invalid_input", "state must be an object")
        facts = _facts(state.get("facts", []))
        focus = self._knowledge_query(str(state.get("focus", "") or " ".join(facts)).strip())
        if not focus:
            raise McpToolError("invalid_input", "state must contain focus or facts")
        policy_facts = [*facts, focus]
        top_k = self._integer(arguments, "top_k", 5, 1)
        ranked = self._ranked_cards(focus, self._iter_cards(), top_k)
        decision_rows: list[dict[str, Any]] = []
        included_rows: list[dict[str, Any]] = []
        decision_summary_bytes = 0
        decision_rows_truncated = False
        for rank, (card, overlap) in enumerate(ranked, 1):
            decision = self._gate_card(card, policy_facts, mode)
            matching_reason = "keyword overlap: {}".format(", ".join(overlap))
            summary = {
                "rank": rank,
                "card_id": card.card_id,
                "matching_reason": matching_reason,
                **decision,
            }
            if len(decision_rows) < self.security_limits.max_gated_decision_summaries:
                summary_bytes = len(
                    json.dumps(summary, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                )
                if decision_summary_bytes + summary_bytes > self.security_limits.max_response_bytes:
                    raise McpToolError(
                        "budget_exceeded",
                        "gated decision summaries exceed the configured response limit",
                    )
                decision_summary_bytes += summary_bytes
                decision_rows.append(summary)
            else:
                decision_rows_truncated = True
            if decision["included"]:
                included_rows.append(self._card_result(card, overlap, decision))
        return {
            "routing_mode": mode,
            "cards": included_rows,
            "gated_decisions": decision_rows,
            "gated_decisions_truncated": decision_rows_truncated,
            "functions": self._rank_functions(focus, top_k),
            "provenance": {"snapshot_hash": self._snapshot_for("retrieve_for_state")},
        }

    @staticmethod
    def _gate_card(
        card: CanonicalKnowledgeCard, facts: list[str], mode: str
    ) -> dict[str, Any]:
        if mode == "ungated":
            return {
                "included": True,
                "reason": "ungated routing does not apply state facts",
            }
        for clause in card.invalid_when:
            phrase = _normalized_phrase(clause)
            clause_tokens = _tokens(clause)
            if phrase and any(clause_tokens.issubset(_tokens(fact)) for fact in facts):
                return {
                    "included": False,
                    "reason": "invalid_when matches state fact: {}".format(phrase),
                }
        for clause in card.applicability:
            clause_tokens = _tokens(clause)
            if clause_tokens and not any(
                clause_tokens.issubset(_tokens(fact)) for fact in facts
            ):
                return {
                    "included": False,
                    "reason": "applicability_not_satisfied",
                }
        return {"included": True, "reason": "no normalized fact conflict"}

    def _rank_functions(self, focus: str, top_k: int) -> list[dict[str, Any]]:
        query = _tokens(focus)
        scored = []
        for entity in self._graph().entities:
            overlap = sorted(query & _tokens("{} {} {}".format(entity.symbol, entity.signature, entity.source)))
            scored.append((len(overlap), entity.entity_id, entity, overlap))
        scored.sort(key=lambda item: (-item[0], item[1]))
        return [
            {
                "entity_id": entity.entity_id,
                "symbol": entity.symbol,
                "path": entity.path,
                "matching_reason": "keyword overlap: {}".format(", ".join(overlap))
                if overlap
                else "included as deterministic code context",
                "provenance": dict(entity.provenance),
            }
            for _, _, entity, overlap in scored[:top_k]
        ]

    def _management(self, tool_name: str, arguments: Mapping[str, Any]) -> Any:
        handler = self._handlers[tool_name]
        if handler is None:
            if tool_name == "get_ingestion_status":
                return {"jobs": dict(self._jobs)}
            raise McpToolError("provider_failure", "{} is not configured".format(tool_name))
        result = handler(arguments)
        if tool_name in {"ingest_wiki", "index_repository"} and isinstance(result, Mapping):
            job_id = result.get("job_id")
            if isinstance(job_id, str) and job_id:
                self._jobs[job_id] = dict(result)
        return result

    def _manifest(self, _: Mapping[str, Any]) -> dict[str, Any]:
        graph = self._graph()
        return {
            "code_graph": {
                "artifact_hash": graph.snapshot_hash or graph.content_hash(),
                "provider": graph.provider,
                "provider_version": graph.provider_version,
                "schema_version": graph.schema_version,
                "source_commit": graph.source_commit,
                "source_snapshot_hash": graph.source_snapshot_hash,
            },
            "knowledge": {
                "accepted_cards": sum(1 for _ in self._iter_cards()),
                "snapshot_hash": self._knowledge_snapshot_hash(),
            },
        }

    def _legacy(self) -> Any:
        if self.legacy_store is None:
            raise McpToolError("provider_failure", "legacy knowledge store is unavailable")
        return self.legacy_store

    def _query_rules(self, arguments: Mapping[str, Any]) -> Any:
        return self._legacy().query_rules(
            arguments.get("keyword"), self._integer(arguments, "top_k", 5, 1)
        )

    def _query_cases(self, arguments: Mapping[str, Any]) -> Any:
        return self._legacy().query_cases(
            arguments.get("keyword"), self._integer(arguments, "top_k", 5, 1)
        )

    def _query_rag(self, arguments: Mapping[str, Any]) -> Any:
        return self._legacy().query_rag(
            self._nonempty(arguments, "text"), self._integer(arguments, "top_k", 5, 1)
        )

    def _broker(self, arguments: Mapping[str, Any]) -> Any:
        if self.broker_matcher is None:
            raise McpToolError("provider_failure", "broker matcher is unavailable")
        self._nonempty(arguments, "observation")
        result = self.broker_matcher(arguments)
        return result.to_dict() if hasattr(result, "to_dict") else result

    def _code_snapshot_hash(self) -> str:
        return "" if self.code_graph is None else self.code_graph.snapshot_hash or self.code_graph.content_hash()

    def _knowledge_snapshot_hash(self) -> str:
        if self.canonical_store is None:
            return _stable_hash({"accepted_cards": None, "manifest": None})
        entries: list[dict[str, str]] = []
        for path in (
            self.canonical_store.cards_dir / "accepted.jsonl",
            self.canonical_store.manifest_path,
        ):
            entries.append({
                "path": path.relative_to(self.canonical_store.root).as_posix(),
                "content_hash": self._bounded_knowledge_file_hash(path),
            })
        return _stable_hash(entries)

    def _bounded_knowledge_file_hash(self, path: Path) -> str:
        if not path.exists():
            return ""
        try:
            if path.stat().st_size > self.security_limits.max_knowledge_file_bytes:
                raise McpToolError("budget_exceeded", "knowledge file exceeds the configured limit")
            digest = sha256()
            with path.open("rb") as handle:
                while True:
                    chunk = handle.read(64 * 1024)
                    if not chunk:
                        break
                    digest.update(chunk)
            return digest.hexdigest()
        except OSError as exc:
            raise McpToolError("provider_failure", "knowledge store is unavailable") from exc

    def _visible_source_snapshot_hash(self) -> str:
        """Return the bounded manifest captured when the source root was loaded."""
        return self._ensure_source_snapshot().content_hash

    def _run_snapshot_hash(self) -> str:
        return _stable_hash(
            {
                "agent_visible_tree": self._visible_source_snapshot_hash(),
                "code_graph": self._code_snapshot_hash(),
                "accepted_knowledge": self._knowledge_snapshot_hash(),
            }
        )

    def _snapshot_for(self, tool_name: str) -> str:
        code, knowledge = self._code_snapshot_hash(), self._knowledge_snapshot_hash()
        if tool_name in {"read_source_file", "read_function", "get_call_graph"}:
            source_tree = self._visible_source_snapshot_hash()
            return (
                _stable_hash({"code_graph": code, "agent_visible_tree": source_tree})
                if code
                else source_tree
            )
        if tool_name in {"search_knowledge", "get_knowledge_card"}:
            return knowledge
        if tool_name == "retrieve_for_state":
            return _stable_hash(
                {
                    "code_graph": code,
                    "agent_visible_tree": self._visible_source_snapshot_hash(),
                    "accepted_knowledge": knowledge,
                }
            )
        return _stable_hash({"code": code, "knowledge": knowledge})

    def _current_snapshot_for(self, tool_name: str) -> str:
        """Build the tool's response provenance from the drifted source tree."""
        source = capture_source_snapshot(
            self.agent_visible_root,
            max_file_bytes=self.security_limits.max_file_bytes,
            max_visible_files=self.security_limits.max_visible_files,
            max_tree_bytes=self.security_limits.max_visible_tree_bytes,
            max_directories=self.security_limits.max_visible_directories,
            max_depth=self.security_limits.max_visible_depth,
        )
        code, knowledge = self._code_snapshot_hash(), self._knowledge_snapshot_hash()
        if tool_name in {"read_source_file", "read_function", "get_call_graph"}:
            return (
                _stable_hash({"code_graph": code, "agent_visible_tree": source.content_hash})
                if code
                else source.content_hash
            )
        if tool_name == "retrieve_for_state":
            return _stable_hash(
                {
                    "code_graph": code,
                    "agent_visible_tree": source.content_hash,
                    "accepted_knowledge": knowledge,
                }
            )
        return self._snapshot_for(tool_name)

    def _envelope(
        self,
        request_id: str,
        snapshot_hash: str,
        *,
        result: Any = None,
        error: Optional[dict[str, str]] = None,
        run_snapshot_hash: Optional[str] = None,
    ) -> dict[str, Any]:
        response: dict[str, Any] = {
            "request_id": request_id,
            "schema_version": SCHEMA_VERSION,
            "snapshot_hash": snapshot_hash,
        }
        response["error" if error is not None else "result"] = error if error is not None else jsonable(result)
        if error is None and run_snapshot_hash is not None:
            response["run_snapshot_hash"] = run_snapshot_hash
        if error is None and len(
            json.dumps(response, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
        ) > self.security_limits.max_response_bytes:
            response.pop("result", None)
            response.pop("run_snapshot_hash", None)
            response["error"] = {
                "code": "budget_exceeded",
                "message": "serialized response exceeds the configured size limit",
            }
        return response
