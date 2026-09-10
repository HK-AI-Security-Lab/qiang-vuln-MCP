"""Minimal external-Harness integration with no index or subprocess plumbing."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from dig_mcp_gateway import (
    SecurityIntelligenceConfig,
    SecurityIntelligenceSession,
    ToolGateway,
)


HarnessStrategy = Callable[[ToolGateway], Mapping[str, Any]]


def discovery_smoke_strategy(tools: ToolGateway) -> Mapping[str, Any]:
    """Replace this function with the team's own model/agent Harness loop."""

    definitions = tools.list_tools()
    return {
        "tools": [definition.name for definition in definitions],
        "code_manifest": tools.call_tool("get_index_manifest", {}),
        "document_search": tools.call_tool(
            "search_documents",
            {"query": "interface token validation before dispatch", "top_k": 3},
        ),
    }


def run_harness(
    config: SecurityIntelligenceConfig,
    strategy: HarnessStrategy,
) -> dict[str, Any]:
    with SecurityIntelligenceSession(config) as session:
        result = dict(strategy(session))
        prepared = session.prepared.to_dict()
        metadata = dict(session.metadata())
    return {
        "run_id": session.run_id,
        "state": session.state,
        "prepared": prepared,
        "metadata": metadata,
        "harness_result": result,
    }


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repository-root", type=Path, required=True)
    parser.add_argument("--workspace-root", type=Path, required=True)
    parser.add_argument("--document-path", type=Path, action="append", default=[])
    parser.add_argument("--document-url", action="append", default=[])
    parser.add_argument("--document-config", type=Path)
    parser.add_argument("--expected-commit", default="")
    parser.add_argument("--run-id", default="")
    parser.add_argument("--code-artifact-root", type=Path)
    parser.add_argument("--code-tool-budget", type=int, default=12)
    parser.add_argument("--document-tool-budget", type=int, default=8)
    parser.add_argument("--refresh-documents", action="store_true")
    parser.add_argument("--force-code-reindex", action="store_true")
    args = parser.parse_args(argv)
    if not args.document_path and not args.document_url and args.document_config is None:
        parser.error(
            "at least one --document-path, --document-url, or --document-config is required"
        )
    return args


def main(argv: Sequence[str] | None = None) -> None:
    args = parse_args(argv)
    report = run_harness(
        SecurityIntelligenceConfig(
            repository_root=args.repository_root,
            workspace_root=args.workspace_root,
            document_paths=tuple(args.document_path),
            document_urls=tuple(args.document_url),
            document_config_path=args.document_config,
            expected_commit=args.expected_commit,
            run_id=args.run_id,
            code_artifact_root=args.code_artifact_root,
            code_tool_budget=args.code_tool_budget,
            document_tool_budget=args.document_tool_budget,
            refresh_documents=args.refresh_documents,
            force_code_reindex=args.force_code_reindex,
        ),
        discovery_smoke_strategy,
    )
    print(json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()

