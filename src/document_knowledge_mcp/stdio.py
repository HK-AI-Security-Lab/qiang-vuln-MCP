"""stdio transport for hierarchical document knowledge tools."""

from __future__ import annotations

import argparse
import inspect
import sys
from pathlib import Path
from typing import Any, Sequence

from execution_audit import DurableAuditJournal, default_audit_path
from knowledge.documents import HierarchicalDocumentIndex

from . import __version__
from .service import DocumentKnowledgeMcpService, DocumentMcpContext


_EMPTY = inspect.Parameter.empty
_TOOL_PARAMETERS: dict[str, list[tuple[str, Any, Any]]] = {
    "search_documents": [
        ("query", str, _EMPTY),
        ("top_k", int, 5),
        ("version_hint", str, ""),
    ],
    "read_document_section": [
        ("section_id", str, _EMPTY),
        ("offset", int, 0),
        ("max_chars", int, 12000),
    ],
    "get_document_outline": [("document_id", str, _EMPTY)],
}


def _bound_tool(service: DocumentKnowledgeMcpService, context: DocumentMcpContext, name: str):
    def tool(**arguments: Any) -> dict[str, Any]:
        return service.call_tool(name, arguments, context)

    tool.__name__ = name
    tool.__signature__ = inspect.Signature(  # type: ignore[attr-defined]
        [
            inspect.Parameter(
                parameter,
                inspect.Parameter.POSITIONAL_OR_KEYWORD,
                default=default,
                annotation=annotation,
            )
            for parameter, annotation, default in _TOOL_PARAMETERS[name]
        ]
    )
    return tool


def run_stdio(service: DocumentKnowledgeMcpService, context: DocumentMcpContext) -> None:
    if sys.version_info < (3, 10):
        raise RuntimeError("Document Knowledge MCP stdio requires Python >= 3.10")
    try:
        from mcp.server.fastmcp import FastMCP
    except ImportError as exc:
        raise RuntimeError("install dig-document-knowledge-mcp") from exc
    server = FastMCP("dig-document-knowledge-mcp")
    for name in service.tool_names:
        server.tool()(_bound_tool(service, context, name))
    server.run(transport="stdio")


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Run hierarchical document MCP over stdio")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--index", type=Path, required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--tool-budget", type=int, default=8)
    parser.add_argument("--audit-jsonl", type=Path)
    parser.add_argument(
        "--response-policy",
        choices=("live", "empty"),
        default="live",
        help="Return live evidence or protocol-valid empty results for controlled evaluation.",
    )
    config = parser.parse_args(argv)
    context = DocumentMcpContext(config.run_id, config.tool_budget)
    audit_path = config.audit_jsonl or default_audit_path("documents", config.run_id)
    audit_journal = DurableAuditJournal(audit_path, task_id=config.run_id)
    service = DocumentKnowledgeMcpService(
        index=HierarchicalDocumentIndex.read(config.index),
        contexts={context.run_id: context},
        audit_journal=audit_journal,
        response_policy=config.response_policy,
    )
    run_stdio(service, context)


if __name__ == "__main__":
    main()
