"""One bounded tool surface combining code intelligence and document knowledge."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping

from document_knowledge_mcp import DocumentKnowledgeMcpService, DocumentMcpContext
from security_code_mcp import SecurityCodeMcpService, SecurityMcpContext


@dataclass(frozen=True)
class CompositeMcpContext:
    run_id: str


class CompositeSecurityMcpService:
    def __init__(
        self,
        *,
        code_service: SecurityCodeMcpService,
        code_context: SecurityMcpContext,
        document_service: DocumentKnowledgeMcpService,
        document_context: DocumentMcpContext,
        context: CompositeMcpContext,
    ) -> None:
        if code_context.run_id != context.run_id or document_context.run_id != context.run_id:
            raise ValueError("all composite contexts must share the same run_id")
        self.code_service = code_service
        self.code_context = code_context
        self.document_service = document_service
        self.document_context = document_context
        self.context = context
        self.tool_names = tuple(sorted(set(code_service.tool_names) | set(document_service.tool_names)))

    def call_tool(self, tool_name: Any, arguments: Any, context: CompositeMcpContext | None) -> dict[str, Any]:
        if context is not self.context:
            return {
                "ok": False,
                "tool": tool_name if isinstance(tool_name, str) else "",
                "run_id": getattr(context, "run_id", ""),
                "result": None,
                "error": {"code": "invalid_input", "message": "composite context is not registered"},
            }
        if tool_name in self.code_service.tool_names:
            return self.code_service.call_tool(tool_name, arguments, self.code_context)
        if tool_name in self.document_service.tool_names:
            return self.document_service.call_tool(tool_name, arguments, self.document_context)
        return {
            "ok": False,
            "tool": tool_name if isinstance(tool_name, str) else "",
            "run_id": context.run_id,
            "result": None,
            "error": {"code": "invalid_input", "message": "unknown composite tool"},
        }
