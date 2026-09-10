"""stdio MCP transport for the Security Code MCP service."""

from __future__ import annotations

import argparse
import inspect
import sys
from pathlib import Path
from typing import Any, Sequence

from code_knowledge.joern import DockerJoernProvider, SubprocessDockerJoernRunner
from code_knowledge.joern_server import SharedDockerJoernRunner
from execution_audit import DurableAuditJournal, default_audit_path

from . import __version__
from .service import SecurityCodeMcpService, SecurityMcpContext


_EMPTY = inspect.Parameter.empty
_TOOL_PARAMETERS: dict[str, list[tuple[str, Any, Any]]] = {
    "find_symbols": [
        ("pattern", str, _EMPTY),
        ("path", str | None, None),
        ("max_results", int, 50),
        ("max_depth", int, 5),
    ],
    "read_symbol": [("symbol", str, _EMPTY), ("max_results", int, 50), ("max_depth", int, 5)],
    "read_source_file": [
        ("path", str, _EMPTY),
        ("start_line", int, 1),
        ("end_line", int | None, None),
        ("max_results", int, 50),
        ("max_depth", int, 5),
    ],
    "get_call_graph": [
        ("symbol", str, _EMPTY),
        ("direction", str, "forward"),
        ("max_results", int, 50),
        ("max_depth", int, 5),
    ],
    "get_control_flow": [
        ("symbol", str, _EMPTY),
        ("max_results", int, 50),
        ("max_depth", int, 5),
    ],
    "get_data_flow": [
        ("source", str, _EMPTY),
        ("sink", str, _EMPTY),
        ("source_kind", str, "call"),
        ("sink_kind", str, "call"),
        ("max_results", int, 50),
        ("max_depth", int, 5),
    ],
    "discover_sinks": [
        ("symbol", str, _EMPTY),
        ("max_results", int, 50),
        ("max_depth", int, 5),
    ],
    "get_evidence": [("evidence_id", str, _EMPTY)],
    "get_index_manifest": [],
}


def _bound_tool(
    service: SecurityCodeMcpService,
    context: SecurityMcpContext,
    tool_name: str,
):
    def tool(**arguments: Any) -> dict[str, Any]:
        cleaned = {key: value for key, value in arguments.items() if value is not None}
        return service.call_tool(tool_name, cleaned, context)

    tool.__name__ = tool_name
    tool.__signature__ = inspect.Signature(  # type: ignore[attr-defined]
        [
            inspect.Parameter(
                name,
                inspect.Parameter.POSITIONAL_OR_KEYWORD,
                default=default,
                annotation=annotation,
            )
            for name, annotation, default in _TOOL_PARAMETERS[tool_name]
        ]
    )
    tool.__annotations__ = {
        name: annotation for name, annotation, _ in _TOOL_PARAMETERS[tool_name]
    }
    tool.__annotations__["return"] = dict[str, Any]
    return tool


def run_stdio(service: SecurityCodeMcpService, context: SecurityMcpContext) -> None:
    if sys.version_info < (3, 10):
        raise RuntimeError("Security Code MCP stdio requires Python >= 3.10")
    registered = service._contexts.get((context.run_id, context.index_id))
    if registered is None or registered is not context:
        raise ValueError("active context must be registered by the server")
    try:
        from mcp.server.fastmcp import FastMCP
    except ImportError as exc:
        raise RuntimeError(
            "Security Code MCP requires the optional dependency: pip install dig-security-code-mcp"
        ) from exc
    server = FastMCP("dig-security-code-mcp")
    for tool_name in service.tool_names:
        server.tool()(_bound_tool(service, context, tool_name))
    server.run(transport="stdio")


def parse_cli_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run the Security Code MCP over stdio")
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--artifact-root", type=Path, required=True)
    parser.add_argument("--index-id", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--tool-budget", type=int, default=12)
    parser.add_argument("--audit-jsonl", type=Path)
    parser.add_argument(
        "--response-policy",
        choices=("live", "empty"),
        default="live",
        help="Return live evidence or protocol-valid empty results for controlled evaluation.",
    )
    parser.add_argument(
        "--joern-session-file",
        type=Path,
        help="Reuse a worker-owned Joern JVM/CPG instead of starting one container per query.",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> None:
    config = parse_cli_args(argv)
    audit_path = config.audit_jsonl or default_audit_path("security-code", config.run_id)
    audit_journal = DurableAuditJournal(audit_path, task_id=config.run_id)
    runner = (
        SharedDockerJoernRunner(
            config.joern_session_file,
            audit_journal=audit_journal,
        )
        if config.joern_session_file is not None
        else SubprocessDockerJoernRunner(audit_journal=audit_journal)
    )
    provider = DockerJoernProvider(config.artifact_root, runner=runner)
    provider.manifest(config.index_id)
    context = SecurityMcpContext(
        run_id=config.run_id,
        index_id=config.index_id,
        tool_budget=config.tool_budget,
    )
    service = SecurityCodeMcpService(
        provider=provider,
        contexts={(context.run_id, context.index_id): context},
        audit_journal=audit_journal,
        response_policy=config.response_policy,
    )
    run_stdio(service, context)


if __name__ == "__main__":
    main()
