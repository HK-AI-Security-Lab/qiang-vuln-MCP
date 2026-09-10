from __future__ import annotations

import pytest

from dig_mcp_gateway import (
    DynamicCompositeToolGateway,
    ToolDefinition,
    ToolGatewayError,
    tool_result,
)


class _Child:
    def __init__(self, name: str, tool: str, *, fail_close: bool = False) -> None:
        self.name = name
        self.tool = tool
        self.fail_close = fail_close
        self.closed = False

    @property
    def gateway_name(self):
        return self.name

    def list_tools(self):
        return (ToolDefinition(self.tool),)

    def call_tool(self, name, arguments):
        return tool_result(name, ok=True, result=dict(arguments))

    def metadata(self, tool_name=None):
        return {"service": self.name}

    def close(self):
        self.closed = True
        if self.fail_close:
            raise RuntimeError("close failed")


def test_dynamic_composite_starts_empty_and_routes_added_gateway() -> None:
    gateway = DynamicCompositeToolGateway()
    child = _Child("documents", "search_documents")

    assert gateway.list_tools() == ()
    gateway.add_gateway("documents", child)

    assert [tool.name for tool in gateway.list_tools()] == ["search_documents"]
    assert gateway.call_tool("search_documents", {"query": "token"})["ok"]
    assert gateway.metadata("search_documents")["service"] == "documents"


def test_dynamic_composite_rejects_duplicate_tools() -> None:
    gateway = DynamicCompositeToolGateway()
    gateway.add_gateway("one", _Child("one", "search"))

    with pytest.raises(ValueError, match="duplicate tool"):
        gateway.add_gateway("two", _Child("two", "search"))


def test_dynamic_composite_closes_all_children_after_one_failure() -> None:
    gateway = DynamicCompositeToolGateway(close_children=True)
    good = _Child("good", "good_tool")
    bad = _Child("bad", "bad_tool", fail_close=True)
    gateway.add_gateway("good", good)
    gateway.add_gateway("bad", bad)

    with pytest.raises(ToolGatewayError, match="failed to close"):
        gateway.close()

    assert bad.closed
    assert good.closed
    gateway.close()
