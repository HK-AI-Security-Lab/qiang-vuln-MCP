from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any

from dig_mcp_gateway import StdioMcpServer, StdioMcpToolGateway


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Discover and optionally call tools through the DIG stdio MCP gateway"
    )
    parser.add_argument("--server-command", required=True)
    parser.add_argument(
        "--server-args-json",
        default="[]",
        help="JSON array passed to the MCP server process",
    )
    parser.add_argument(
        "--server-arg",
        action="append",
        default=[],
        help="Repeatable server argument; use --server-arg=--flag for flag values",
    )
    parser.add_argument("--server-cwd", type=Path)
    parser.add_argument("--tool")
    parser.add_argument("--arguments-json", default="{}")
    parser.add_argument("--output", type=Path)
    args = parser.parse_args()

    server_args = list(args.server_arg) or json.loads(args.server_args_json)
    arguments = json.loads(args.arguments_json)
    if not isinstance(server_args, list) or not all(
        isinstance(value, str) for value in server_args
    ):
        parser.error("--server-args-json must be a JSON string array")
    if not isinstance(arguments, dict):
        parser.error("--arguments-json must be a JSON object")

    report: dict[str, Any]
    with StdioMcpToolGateway(
        StdioMcpServer(
            command=args.server_command,
            args=tuple(server_args),
            cwd=args.server_cwd,
        )
    ) as gateway:
        report = {
            "gateway": dict(gateway.metadata()),
            "tools": [tool.to_dict() for tool in gateway.list_tools()],
        }
        if args.tool:
            report["call"] = {
                "tool": args.tool,
                "arguments": arguments,
                "response": dict(gateway.call_tool(args.tool, arguments)),
            }

    encoded = json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2) + "\n"
    if args.output is not None:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(encoded, encoding="utf-8")
        print(args.output)
    else:
        print(encoded, end="")


if __name__ == "__main__":
    main()
