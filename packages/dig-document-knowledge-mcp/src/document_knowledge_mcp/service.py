"""Bounded document tools: search previews first, read full sections on demand."""

from __future__ import annotations

from dataclasses import dataclass
from hashlib import sha256
from typing import Any, Mapping

from execution_audit import DurableAuditJournal, audit_execution
from dig_mcp_gateway import (
    EVIDENCE_PROTOCOL_VERSION,
    protocol_error,
    tool_result,
)
from knowledge.documents import HierarchicalDocumentIndex


RESPONSE_POLICIES = {"live", "empty"}

DOCUMENT_TOOL_DEFINITIONS = (
    {
        "name": "search_documents",
        "description": "Search architecture, security, installation, and versioned documents; returns previews and section IDs.",
        "input_schema": {
            "type": "object",
            "properties": {
                "query": {"type": "string"},
                "top_k": {"type": "integer", "minimum": 1, "maximum": 20},
                "version_hint": {"type": "string"},
            },
            "required": ["query"],
            "additionalProperties": False,
        },
    },
    {
        "name": "read_document_section",
        "description": "Read one relevant parent document section with bounded pagination.",
        "input_schema": {
            "type": "object",
            "properties": {
                "section_id": {"type": "string"},
                "offset": {"type": "integer", "minimum": 0},
                "max_chars": {"type": "integer", "minimum": 1, "maximum": 24000},
            },
            "required": ["section_id"],
            "additionalProperties": False,
        },
    },
    {
        "name": "get_document_outline",
        "description": "List the section hierarchy for one document.",
        "input_schema": {
            "type": "object",
            "properties": {"document_id": {"type": "string"}},
            "required": ["document_id"],
            "additionalProperties": False,
        },
    },
)


@dataclass(frozen=True)
class DocumentMcpContext:
    run_id: str
    tool_budget: int = 8

    def __post_init__(self) -> None:
        if not self.run_id:
            raise ValueError("DocumentMcpContext requires run_id")
        if not isinstance(self.tool_budget, int) or isinstance(self.tool_budget, bool) or self.tool_budget < 0:
            raise ValueError("tool_budget must be a non-negative integer")


class DocumentKnowledgeMcpService:
    """Expose coarse document retrieval without flooding the model context."""

    tool_names = ("get_document_outline", "read_document_section", "search_documents")
    tool_definitions = DOCUMENT_TOOL_DEFINITIONS

    def __init__(
        self,
        *,
        index: HierarchicalDocumentIndex,
        contexts: Mapping[str, DocumentMcpContext],
        audit_journal: DurableAuditJournal | None = None,
        response_policy: str = "live",
    ) -> None:
        self.index = index
        self._contexts = dict(contexts)
        self.audit_journal = audit_journal
        if response_policy not in RESPONSE_POLICIES:
            raise ValueError("response_policy must be live or empty")
        self.response_policy = response_policy
        self._remaining = {run_id: context.tool_budget for run_id, context in contexts.items()}

    def call_tool(
        self,
        tool_name: Any,
        arguments: Any,
        context: DocumentMcpContext | None,
        *,
        parent_request_id: str | None = None,
    ) -> dict[str, Any]:
        input_value = {
            "tool_name": tool_name,
            "arguments": arguments,
            "context": {"run_id": getattr(context, "run_id", "")},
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
        context: DocumentMcpContext | None,
    ) -> dict[str, Any]:
        safe_name = tool_name if isinstance(tool_name, str) else ""
        try:
            bound = self._resolve_context(context)
            if tool_name not in self.tool_names:
                raise ValueError("unknown document tool")
            if not isinstance(arguments, Mapping):
                raise ValueError("tool arguments must be an object")
            self._consume(bound)
            if self.response_policy == "empty":
                result = self._empty_result(tool_name, arguments, bound)
            elif tool_name == "search_documents":
                result = self._search(arguments, bound)
            elif tool_name == "read_document_section":
                result = self._read(arguments, bound)
            else:
                result = self._outline(arguments)
            return tool_result(
                tool_name,
                ok=True,
                run_id=bound.run_id,
                remaining_tool_budget=self._remaining[bound.run_id],
                result=result,
            )
        except (ValueError, KeyError) as exc:
            return tool_result(
                safe_name,
                ok=False,
                run_id=getattr(context, "run_id", ""),
                remaining_tool_budget=None,
                error=protocol_error("invalid_input", str(exc)),
            )

    def _resolve_context(self, context: DocumentMcpContext | None) -> DocumentMcpContext:
        if context is None:
            raise ValueError("registered document context is required")
        registered = self._contexts.get(context.run_id)
        if registered is None or registered is not context:
            raise ValueError("document context is not registered")
        return registered

    def _consume(self, context: DocumentMcpContext) -> None:
        if self._remaining[context.run_id] < 1:
            raise ValueError("document tool budget is exhausted")
        self._remaining[context.run_id] -= 1

    def _empty_result(
        self,
        tool_name: str,
        arguments: Mapping[str, Any],
        context: DocumentMcpContext,
    ) -> dict[str, Any]:
        if tool_name == "search_documents":
            query = self._text(arguments, "query")
            top_k = self._integer(arguments, "top_k", 5, 20)
            if top_k < 1:
                raise ValueError("top_k must be at least 1")
            self._text(arguments, "version_hint", optional=True)
            return {"query": query, "evidence": []}
        if tool_name == "read_document_section":
            self._text(arguments, "section_id")
            self._integer(arguments, "offset", 0, 10_000_000)
            self._integer(arguments, "max_chars", 12_000, 24_000)
            return {"evidence": []}
        document_id = self._text(arguments, "document_id")
        return {"document_id": document_id, "sections": []}

    @staticmethod
    def _text(arguments: Mapping[str, Any], key: str, *, optional: bool = False) -> str:
        value = arguments.get(key, "")
        if not isinstance(value, str) or len(value) > 1024 or (not optional and not value.strip()):
            raise ValueError("{} must be bounded text".format(key))
        return value.strip()

    @staticmethod
    def _integer(arguments: Mapping[str, Any], key: str, default: int, maximum: int) -> int:
        value = arguments.get(key, default)
        if not isinstance(value, int) or isinstance(value, bool) or not 0 <= value <= maximum:
            raise ValueError("{} is outside its allowed range".format(key))
        return value

    @staticmethod
    def _evidence_id(run_id: str, tool: str, identity: str) -> str:
        return "doc_ev_{}".format(
            sha256("\0".join((run_id, tool, identity)).encode("utf-8")).hexdigest()
        )

    def _search(self, arguments: Mapping[str, Any], context: DocumentMcpContext) -> dict[str, Any]:
        query = self._text(arguments, "query")
        top_k = self._integer(arguments, "top_k", 5, 20)
        if top_k < 1:
            raise ValueError("top_k must be at least 1")
        rows = self.index.search(
            query,
            top_k=top_k,
            version_hint=self._text(arguments, "version_hint", optional=True),
        )
        evidence = []
        for row in rows:
            evidence.append(
                {
                    "schema_version": EVIDENCE_PROTOCOL_VERSION,
                    "evidence_id": self._evidence_id(context.run_id, "search_documents", row["section_id"]),
                    "kind": "document_search",
                    "summary": "{} — {}".format(row["title"], " / ".join(row["heading_path"])),
                    "locations": [
                        {
                            "path": row["source_uri"],
                            "start_line": row["start_line"],
                            "end_line": row["end_line"],
                        }
                    ],
                    "data": row,
                    "provenance": {"document_id": row["document_id"], "section_id": row["section_id"]},
                }
            )
        return {"query": query, "evidence": evidence}

    def _read(self, arguments: Mapping[str, Any], context: DocumentMcpContext) -> dict[str, Any]:
        section_id = self._text(arguments, "section_id")
        row = self.index.read_section(
            section_id,
            offset=self._integer(arguments, "offset", 0, 10_000_000),
            max_chars=self._integer(arguments, "max_chars", 12_000, 24_000),
        )
        evidence = {
            "schema_version": EVIDENCE_PROTOCOL_VERSION,
            "evidence_id": self._evidence_id(
                context.run_id,
                "read_document_section",
                "{}:{}".format(section_id, row["offset"]),
            ),
            "kind": "document_section",
            "summary": "{} — {}".format(row["title"], " / ".join(row["heading_path"])),
            "locations": [
                {
                    "path": row["source_uri"],
                    "start_line": row["start_line"],
                    "end_line": row["end_line"],
                }
            ],
            "data": row,
            "provenance": {"document_id": row["document_id"], "section_id": section_id},
        }
        return {"evidence": [evidence]}

    def _outline(self, arguments: Mapping[str, Any]) -> dict[str, Any]:
        document_id = self._text(arguments, "document_id")
        return {"document_id": document_id, "sections": self.index.outline(document_id)}
