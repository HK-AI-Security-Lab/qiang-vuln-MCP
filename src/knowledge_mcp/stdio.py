"""Optional stdio transport backed by the external ``mcp`` dependency."""

from __future__ import annotations

import argparse
import inspect
import json
import sys
from pathlib import Path
from typing import Any, Sequence

from code_knowledge.legacy import CodeGraph, CodeGraphStore
from knowledge.store import CanonicalStore
from .service import CapabilityContext, KnowledgeMcpService


_REQUIRED = inspect.Parameter.empty
_TOOL_PARAMETERS: dict[str, tuple[tuple[str, Any, Any], ...]] = {
    "read_source_file": (("path", str, _REQUIRED),),
    "read_function": (("entity_id", str, _REQUIRED),),
    "get_call_graph": (
        ("entity_id", str, _REQUIRED),
        ("direction", str, "forward"),
        ("depth", int, 1),
        ("node_limit", int, 50),
    ),
    "search_knowledge": (("query", str, _REQUIRED), ("top_k", int, 5)),
    "get_knowledge_card": (("card_id", str, _REQUIRED),),
    "retrieve_for_state": (
        ("routing_mode", str, _REQUIRED),
        ("state", dict[str, Any], _REQUIRED),
        ("top_k", int, 5),
    ),
    "ingest_wiki": (("seed_url", str, _REQUIRED),),
    "index_repository": (("repository", str, _REQUIRED),),
    "get_ingestion_status": (),
    "get_manifest": (),
    "query_rules": (("keyword", str, None), ("top_k", int, 5)),
    "query_cases": (("keyword", str, None), ("top_k", int, 5)),
    "query_rag": (("text", str, _REQUIRED), ("top_k", int, 5)),
    "broker_match": (("observation", str, _REQUIRED),),
}


def _parse_context_spec(value: str) -> CapabilityContext:
    parts = value.split(":")
    if len(parts) not in {3, 4}:
        raise argparse.ArgumentTypeError(
            "context must be run_id:condition_id:capability[:budget]"
        )
    run_id, condition_id, capability = parts[:3]
    budget = None
    if len(parts) == 4:
        try:
            budget = int(parts[3])
        except ValueError as exc:
            raise argparse.ArgumentTypeError("context budget must be an integer") from exc
    try:
        return CapabilityContext(run_id, condition_id, capability, budget)
    except ValueError as exc:
        raise argparse.ArgumentTypeError(str(exc)) from exc


def _parse_active_context(value: str) -> tuple[str, str]:
    parts = value.split(":")
    if len(parts) != 2 or not all(parts):
        raise argparse.ArgumentTypeError(
            "active context must be run_id:condition_id"
        )
    return parts[0], parts[1]


def parse_cli_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(prog="dig-knowledge-mcp")
    parser.add_argument("--agent-visible-root", type=Path, default=Path.cwd())
    parser.add_argument("--knowledge-root", type=Path)
    parser.add_argument("--code-graph-path", type=Path)
    parser.add_argument("--context", action="append", type=_parse_context_spec, default=[])
    parser.add_argument("--active-context", type=_parse_active_context, required=True)
    parser.add_argument(
        "--enable-legacy-cards",
        action="store_true",
        help="Explicitly enable the stopped Knowledge Card MCP for historical experiments.",
    )
    return parser.parse_args(argv)


def _load_code_graph(path: Path) -> CodeGraph:
    path = Path(path)
    if path.is_dir() or path.name == "code_graph.json":
        return CodeGraphStore(path if path.is_dir() else path.parent).read()
    value = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(value, dict):
        raise ValueError("code graph artifact must be a JSON object")
    return CodeGraph.from_dict(value)


def build_service(config: argparse.Namespace) -> KnowledgeMcpService:
    contexts = {
        (context.run_id, context.condition_id): context
        for context in config.context
    }
    return KnowledgeMcpService(
        agent_visible_root=Path(config.agent_visible_root),
        canonical_store=(
            CanonicalStore(Path(config.knowledge_root))
            if config.knowledge_root is not None
            else None
        ),
        code_graph=(
            _load_code_graph(Path(config.code_graph_path))
            if config.code_graph_path is not None
            else None
        ),
        contexts=contexts,
    )


def resolve_active_context(
    config: argparse.Namespace, service: KnowledgeMcpService
) -> CapabilityContext:
    active = service._contexts.get(config.active_context)
    if active is None:
        raise ValueError("active context is not registered")
    return active


def _bound_tool(
    service: KnowledgeMcpService,
    active_context: CapabilityContext,
    tool_name: str,
):
    def tool(**arguments: Any) -> dict[str, Any]:
        return service.call_tool(tool_name, arguments, active_context)

    tool.__name__ = tool_name
    parameters = [
        inspect.Parameter(
            name,
            inspect.Parameter.POSITIONAL_OR_KEYWORD,
            default=default,
            annotation=annotation,
        )
        for name, annotation, default in _TOOL_PARAMETERS[tool_name]
    ]
    tool.__signature__ = inspect.Signature(parameters)  # type: ignore[attr-defined]
    tool.__annotations__ = {
        name: annotation for name, annotation, _ in _TOOL_PARAMETERS[tool_name]
    }
    tool.__annotations__["return"] = dict[str, Any]
    return tool


def run_stdio(
    service: KnowledgeMcpService, active_context: CapabilityContext
) -> None:
    if sys.version_info < (3, 10):
        raise RuntimeError("stdio MCP requires Python >= 3.10")
    registered = service._contexts.get(
        (active_context.run_id, active_context.condition_id)
    )
    if registered is None or registered is not active_context:
        raise ValueError("active context must be registered by the server")
    try:
        from mcp.server.fastmcp import FastMCP
    except ImportError as exc:
        raise RuntimeError(
            "stdio MCP requires the optional dependency: pip install 'dig[mcp]'"
        ) from exc

    server = FastMCP("dig-knowledge-mcp")
    for tool_name in service.tool_names:
        server.tool()(_bound_tool(service, active_context, tool_name))
    server.run(transport="stdio")


def main(argv: Sequence[str] | None = None) -> None:
    config = parse_cli_args(argv)
    if not config.enable_legacy_cards:
        raise SystemExit(
            "Legacy Knowledge Card MCP is stopped. Use dig-knowledge-mcp for the "
            "hierarchical document MCP, or pass --enable-legacy-cards only for a historical experiment."
        )
    service = build_service(config)
    run_stdio(service, resolve_active_context(config, service))


if __name__ == "__main__":
    main()
