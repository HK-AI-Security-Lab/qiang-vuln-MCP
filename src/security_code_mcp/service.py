"""Bounded Security Code MCP service with explicit evidence identities."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from code_knowledge.provider import SecurityCodeProvider, SecurityProviderError
from code_knowledge.security_contracts import EvidenceBundle, SecurityQuery
from execution_audit import DurableAuditJournal, audit_execution
from dig_mcp_gateway import protocol_error, tool_result


QUERY_TOOLS = {
    "find_symbols": "find_symbols",
    "read_symbol": "read_symbol",
    "read_source_file": "read_source_file",
    "get_call_graph": "call_graph",
    "get_control_flow": "control_flow",
    "get_data_flow": "data_flow",
    "discover_sinks": "discover_sinks",
}
READ_TOOLS = {"get_evidence", "get_index_manifest"}
RESPONSE_POLICIES = {"live", "empty"}

SECURITY_CODE_TOOL_DEFINITIONS = (
    {
        "name": "find_symbols",
        "description": "Find code symbols by pattern and optional repository-relative path.",
        "input_schema": {
            "type": "object",
            "properties": {
                "pattern": {"type": "string"},
                "path": {"type": ["string", "null"]},
                "max_results": {"type": "integer", "minimum": 1, "maximum": 500},
                "max_depth": {"type": "integer", "minimum": 1, "maximum": 20},
            },
            "required": ["pattern"],
            "additionalProperties": False,
        },
    },
    {
        "name": "read_symbol",
        "description": (
            "Read the full source body of one symbol (method name or full name), "
            "with signature and exact line span. Bodies longer than 24000 "
            "characters are truncated with code_truncated=true; page through "
            "large files with read_source_file instead."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "symbol": {"type": "string"},
                "max_results": {"type": "integer", "minimum": 1, "maximum": 500},
                "max_depth": {"type": "integer", "minimum": 1, "maximum": 20},
            },
            "required": ["symbol"],
            "additionalProperties": False,
        },
    },
    {
        "name": "read_source_file",
        "description": (
            "Read a repository source file by path with line-range pagination. "
            "path is a repository-relative path. Exact paths match first; "
            "otherwise every indexed file whose path ends with '/' + path "
            "is returned. Default window is 400 lines from start_line; use "
            "next_start_line from the result to continue."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "path": {"type": "string"},
                "start_line": {"type": "integer", "minimum": 1},
                "end_line": {"type": "integer", "minimum": 1},
                "max_results": {"type": "integer", "minimum": 1, "maximum": 500},
                "max_depth": {"type": "integer", "minimum": 1, "maximum": 20},
            },
            "required": ["path"],
            "additionalProperties": False,
        },
    },
    {
        "name": "get_call_graph",
        "description": (
            "Inspect callers (reverse) or callees (forward) of a symbol with "
            "true N-hop expansion: max_depth bounds the number of hops and "
            "each edge records its hop in the depth field. Cycles are cut, so "
            "recursive call chains terminate."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "symbol": {"type": "string"},
                "direction": {"type": "string", "enum": ["forward", "reverse"]},
                "max_results": {"type": "integer", "minimum": 1, "maximum": 500},
                "max_depth": {"type": "integer", "minimum": 1, "maximum": 20},
            },
            "required": ["symbol"],
            "additionalProperties": False,
        },
    },
    {
        "name": "get_control_flow",
        "description": (
            "Inspect ordered control-flow evidence for a symbol. Low "
            "signal-to-noise for reading code: use only to confirm that a "
            "branch structure exists, not to read node by node. Prefer "
            "read_symbol for actual source."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "symbol": {"type": "string"},
                "max_results": {"type": "integer", "minimum": 1, "maximum": 500},
                "max_depth": {"type": "integer", "minimum": 1, "maximum": 20},
            },
            "required": ["symbol"],
            "additionalProperties": False,
        },
    },
    {
        "name": "get_data_flow",
        "description": (
            "Inspect bounded source-to-sink data-flow evidence. By default "
            "source and sink are call-name patterns (source_kind/sink_kind "
            "\"call\"). With kind \"method\", the pattern resolves to a method "
            "symbol: its parameters become sources, or calls inside it become "
            "sinks. Use discover_sinks first if the sink name is unknown."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "source": {"type": "string"},
                "sink": {"type": "string"},
                "source_kind": {"type": "string", "enum": ["call", "method"]},
                "sink_kind": {"type": "string", "enum": ["call", "method"]},
                "max_results": {"type": "integer", "minimum": 1, "maximum": 500},
                "max_depth": {"type": "integer", "minimum": 1, "maximum": 20},
            },
            "required": ["source", "sink"],
            "additionalProperties": False,
        },
    },
    {
        "name": "discover_sinks",
        "description": (
            "Given an entry method, enumerate built-in dangerous sinks "
            "(memory corruption, command execution, path resolution) that are "
            "reachable by data flow from the method's parameters. Turns "
            "sink guessing into sink enumeration; follow up with "
            "get_data_flow for a specific sink."
        ),
        "input_schema": {
            "type": "object",
            "properties": {
                "symbol": {"type": "string"},
                "max_results": {"type": "integer", "minimum": 1, "maximum": 500},
                "max_depth": {"type": "integer", "minimum": 1, "maximum": 20},
            },
            "required": ["symbol"],
            "additionalProperties": False,
        },
    },
    {
        "name": "get_evidence",
        "description": "Read one previously observed code evidence item by ID.",
        "input_schema": {
            "type": "object",
            "properties": {"evidence_id": {"type": "string"}},
            "required": ["evidence_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "get_index_manifest",
        "description": "Read immutable code-index provenance.",
        "input_schema": {
            "type": "object",
            "properties": {},
            "additionalProperties": False,
        },
    },
)


@dataclass(frozen=True)
class SecurityMcpContext:
    run_id: str
    index_id: str
    tool_budget: int = 12

    def __post_init__(self) -> None:
        if not self.run_id or not self.index_id:
            raise ValueError("SecurityMcpContext requires run_id and index_id")
        if not isinstance(self.tool_budget, int) or isinstance(self.tool_budget, bool) or self.tool_budget < 0:
            raise ValueError("tool_budget must be a non-negative integer")


class SecurityCodeMcpService:
    """Expose provider-neutral code analysis tools without raw CPGQL access."""

    tool_names = tuple(sorted(set(QUERY_TOOLS) | READ_TOOLS))
    tool_definitions = SECURITY_CODE_TOOL_DEFINITIONS

    def __init__(
        self,
        *,
        provider: SecurityCodeProvider,
        contexts: Mapping[tuple[str, str], SecurityMcpContext],
        audit_journal: DurableAuditJournal | None = None,
        response_policy: str = "live",
    ) -> None:
        if not isinstance(provider, SecurityCodeProvider):
            raise ValueError("provider must implement SecurityCodeProvider")
        self.provider = provider
        self._contexts = dict(contexts)
        self.audit_journal = audit_journal
        if response_policy not in RESPONSE_POLICIES:
            raise ValueError("response_policy must be live or empty")
        self.response_policy = response_policy
        self._remaining = {
            key: context.tool_budget for key, context in self._contexts.items()
        }
        self._evidence: dict[tuple[str, str], dict[str, Any]] = {}

    def call_tool(
        self,
        tool_name: Any,
        arguments: Any,
        context: SecurityMcpContext | None,
        *,
        parent_request_id: str | None = None,
    ) -> dict[str, Any]:
        input_value = {
            "tool_name": tool_name,
            "arguments": arguments,
            "context": {
                "run_id": getattr(context, "run_id", ""),
                "index_id": getattr(context, "index_id", ""),
            },
        }
        return audit_execution(
            journal=self.audit_journal,
            component="mcp_tool",
            operation=str(tool_name) if isinstance(tool_name, str) else "invalid_tool",
            input_value=input_value,
            invoke=lambda: self._call_tool_unobserved(tool_name, arguments, context),
            event_prefix="mcp.tool",
            metadata={
                "service": type(self).__name__,
                "entrypoint": "service",
                "response_policy": self.response_policy,
            },
            parent_request_id=parent_request_id,
            agent_run_id=str(getattr(context, "run_id", "")),
            arguments_value=arguments,
            include_mcp_observability=True,
        )

    def _call_tool_unobserved(
        self,
        tool_name: Any,
        arguments: Any,
        context: SecurityMcpContext | None,
    ) -> dict[str, Any]:
        safe_name = tool_name if type(tool_name) is str else ""
        try:
            bound = self._resolve_context(context)
            if type(tool_name) is not str or tool_name not in self.tool_names:
                raise ValueError("unknown tool")
            if not isinstance(arguments, Mapping):
                raise ValueError("tool arguments must be an object")
            self._consume_budget(bound)
            if self.response_policy == "empty":
                result = self._empty_result(tool_name, arguments, bound)
            elif tool_name in QUERY_TOOLS:
                result = self._query(tool_name, arguments, bound)
            elif tool_name == "get_evidence":
                result = self._get_evidence(arguments, bound)
            else:
                result = self.provider.manifest(bound.index_id).to_dict()  # type: ignore[attr-defined]
            return tool_result(
                tool_name,
                ok=True,
                run_id=bound.run_id,
                index_id=bound.index_id,
                remaining_tool_budget=self._remaining[(bound.run_id, bound.index_id)],
                result=result,
            )
        except (ValueError, KeyError) as exc:
            return self._error(safe_name, context, "invalid_input", str(exc))
        except SecurityProviderError as exc:
            return self._error(safe_name, context, "provider_failure", str(exc)[:1000])
        except Exception:
            return self._error(safe_name, context, "internal_error", "security tool failed")

    def _resolve_context(self, context: SecurityMcpContext | None) -> SecurityMcpContext:
        if context is None:
            raise ValueError("registered context is required")
        key = (context.run_id, context.index_id)
        registered = self._contexts.get(key)
        if registered is None or registered is not context:
            raise ValueError("context is not registered")
        return registered

    def _consume_budget(self, context: SecurityMcpContext) -> None:
        key = (context.run_id, context.index_id)
        remaining = self._remaining[key]
        if remaining < 1:
            raise ValueError("tool budget is exhausted")
        self._remaining[key] = remaining - 1

    def _empty_result(
        self,
        tool_name: str,
        arguments: Mapping[str, Any],
        context: SecurityMcpContext,
    ) -> dict[str, Any]:
        if tool_name in QUERY_TOOLS:
            query = self._build_query(tool_name, arguments, context)
            return {"query": query.to_dict(), "evidence": []}
        if tool_name == "get_evidence":
            self._text(arguments, "evidence_id")
            return {}
        return {}

    def _build_query(
        self,
        tool_name: str,
        arguments: Mapping[str, Any],
        context: SecurityMcpContext,
    ) -> SecurityQuery:
        kind = QUERY_TOOLS[tool_name]
        query_arguments: dict[str, Any]
        if kind == "find_symbols":
            query_arguments = {"pattern": self._text(arguments, "pattern")}
            if "path" in arguments:
                query_arguments["path"] = self._text(arguments, "path")
        elif kind == "read_symbol":
            query_arguments = {"symbol": self._text(arguments, "symbol")}
        elif kind == "read_source_file":
            query_arguments = {"path": self._text(arguments, "path")}
            start_line = self._integer(arguments, "start_line", 1, maximum=10_000_000)
            query_arguments["start_line"] = str(start_line)
            if "end_line" in arguments:
                end_line = self._integer(arguments, "end_line", 1, maximum=10_000_000)
                if end_line < start_line:
                    raise ValueError("end_line must not precede start_line")
                query_arguments["end_line"] = str(end_line)
        elif kind == "call_graph":
            query_arguments = {
                "symbol": self._text(arguments, "symbol"),
                "direction": str(arguments.get("direction", "forward")),
            }
        elif kind == "control_flow":
            query_arguments = {"symbol": self._text(arguments, "symbol")}
        elif kind == "discover_sinks":
            query_arguments = {"symbol": self._text(arguments, "symbol")}
        else:
            query_arguments = {
                "source": self._text(arguments, "source"),
                "sink": self._text(arguments, "sink"),
            }
            for kind_key in ("source_kind", "sink_kind"):
                if kind_key in arguments:
                    kind_value = str(arguments[kind_key])
                    if kind_value not in {"call", "method"}:
                        raise ValueError("{} must be call or method".format(kind_key))
                    query_arguments[kind_key] = kind_value
        return SecurityQuery.create(
            index_id=context.index_id,
            kind=kind,
            arguments=query_arguments,
            max_results=self._integer(arguments, "max_results", 50, maximum=500),
            max_depth=self._integer(arguments, "max_depth", 5, maximum=20),
        )

    def _query(
        self,
        tool_name: str,
        arguments: Mapping[str, Any],
        context: SecurityMcpContext,
    ) -> dict[str, Any]:
        query = self._build_query(tool_name, arguments, context)
        bundle = self.provider.query(query)
        self._record_evidence(bundle, context)
        return bundle.to_dict()

    def _record_evidence(self, bundle: EvidenceBundle, context: SecurityMcpContext) -> None:
        for evidence in bundle.evidence:
            self._evidence[(context.run_id, evidence.evidence_id)] = evidence.to_dict()

    def _get_evidence(
        self, arguments: Mapping[str, Any], context: SecurityMcpContext
    ) -> dict[str, Any]:
        evidence_id = self._text(arguments, "evidence_id")
        evidence = self._evidence.get((context.run_id, evidence_id))
        if evidence is None:
            raise ValueError("evidence_id is not available in this run")
        return dict(evidence)

    @staticmethod
    def _text(arguments: Mapping[str, Any], key: str) -> str:
        value = arguments.get(key)
        if not isinstance(value, str) or not value.strip() or len(value) > 512:
            raise ValueError("{} must be bounded non-empty text".format(key))
        return value.strip()

    @staticmethod
    def _integer(
        arguments: Mapping[str, Any], key: str, default: int, *, maximum: int
    ) -> int:
        value = arguments.get(key, default)
        if not isinstance(value, int) or isinstance(value, bool) or not 1 <= value <= maximum:
            raise ValueError("{} must be between 1 and {}".format(key, maximum))
        return value

    def _error(
        self,
        tool_name: str,
        context: SecurityMcpContext | None,
        code: str,
        message: str,
    ) -> dict[str, Any]:
        return tool_result(
            tool_name,
            ok=False,
            run_id=getattr(context, "run_id", ""),
            index_id=getattr(context, "index_id", ""),
            remaining_tool_budget=None,
            error=protocol_error(code, message),
        )
