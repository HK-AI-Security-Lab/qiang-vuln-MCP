"""Backward-compatible import path for the standalone ``dig-mcp-gateway`` SDK."""

from dig_mcp_gateway import (
    CompositeToolGateway,
    LocalServiceToolGateway,
    StdioMcpServer,
    StdioMcpToolGateway,
    ToolDefinition,
    ToolGateway,
    ToolGatewayError,
    coerce_tool_definitions,
)

__all__ = [
    "CompositeToolGateway",
    "LocalServiceToolGateway",
    "StdioMcpServer",
    "StdioMcpToolGateway",
    "ToolDefinition",
    "ToolGateway",
    "ToolGatewayError",
    "coerce_tool_definitions",
]