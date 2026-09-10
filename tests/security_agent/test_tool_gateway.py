from __future__ import annotations

import sys
from pathlib import Path

import pytest

from code_knowledge.security_contracts import SecurityConclusion
from execution_audit import verify_event_journal
from knowledge.documents import HierarchicalDocumentIndex, parse_document
from security_agent import (
    AgentProtocolError,
    CompositeToolGateway,
    LocalServiceToolGateway,
    SecurityAgentRunner,
    SecurityAgentTask,
    StdioMcpServer,
    StdioMcpToolGateway,
    ToolCall,
    ToolDefinition,
)
from security_agent.openai_backend import OpenAIResponsesSecurityBackend


class _Service:
    def __init__(self, name: str) -> None:
        self.tool_names = (name,)
        self.calls: list[tuple[str, dict]] = []

    def call_tool(self, name, arguments, context):
        self.calls.append((name, dict(arguments)))
        return {"ok": True, "tool": name, "result": {"source": context}}


def test_composite_gateway_discovers_and_routes_without_service_types() -> None:
    code = _Service("inspect_code")
    docs = _Service("search_docs")
    gateway = CompositeToolGateway(
        {
            "code": LocalServiceToolGateway(code, "code-context"),
            "docs": LocalServiceToolGateway(docs, "docs-context"),
        }
    )

    assert [tool.name for tool in gateway.list_tools()] == [
        "inspect_code",
        "search_docs",
    ]
    assert gateway.call_tool("search_docs", {"query": "token"})["result"] == {
        "source": "docs-context"
    }
    assert not code.calls
    assert docs.calls == [("search_docs", {"query": "token"})]


def test_model_backend_uses_arbitrary_discovered_mcp_schema() -> None:
    definition = ToolDefinition(
        name="custom_security_lookup",
        description="Look up an implementation-specific security fact.",
        input_schema={
            "type": "object",
            "properties": {
                "query": {"type": "string", "minLength": 2},
                "limit": {"type": "integer", "minimum": 1},
            },
            "required": ["query"],
            "additionalProperties": False,
        },
    )
    backend = OpenAIResponsesSecurityBackend(
        tool_definitions=(definition,), client=object()
    )

    tool = backend._tools()[0]
    assert tool["name"] == "custom_security_lookup"
    assert tool["description"] == definition.description
    assert tool["parameters"]["properties"]["query"]["minLength"] == 2
    assert tool["parameters"]["properties"]["limit"] == {
        "anyOf": [
            {"type": "integer", "minimum": 1},
            {"type": "null"},
        ]
    }
    assert "intent" in tool["parameters"]["properties"]


class _UnknownToolBackend:
    def decide(self, state):
        return ToolCall("not_discovered", {})


class _DocumentMcpBackend:
    def decide(self, state):
        if not state.steps:
            return ToolCall(
                "search_documents", {"query": "interface token", "top_k": 2}
            )
        return SecurityConclusion(
            verdict="protected",
            rationale="The document evidence states the required validation.",
            evidence_ids=state.evidence_ids,
        )


def test_runner_rejects_tools_not_discovered_from_gateway() -> None:
    gateway = LocalServiceToolGateway(_Service("allowed_tool"), "context")
    runner = SecurityAgentRunner(gateway=gateway, backend=_UnknownToolBackend())

    with pytest.raises(AgentProtocolError, match="not exposed by the gateway"):
        runner.run(SecurityAgentTask("gateway-policy", "Use only discovered tools."))


def test_real_stdio_mcp_gateway_discovers_schema_and_calls_document_tool(
    tmp_path: Path,
) -> None:
    pytest.importorskip("mcp")
    index_path = tmp_path / "documents.json"
    audit_path = tmp_path / "document-mcp-audit.jsonl"
    HierarchicalDocumentIndex(
        parse_document(
            "# IPC security\nValidate the interface token before dispatch.\n",
            source_uri="security.md",
        )
    ).write(index_path)
    server = StdioMcpServer(
        command=sys.executable,
        args=(
            "-m",
            "document_knowledge_mcp.stdio",
            "--index",
            str(index_path),
            "--run-id",
            "stdio-gateway-test",
            "--tool-budget",
            "4",
            "--audit-jsonl",
            str(audit_path),
        ),
        cwd=Path.cwd(),
    )

    with StdioMcpToolGateway(server, startup_timeout_seconds=20) as gateway:
        tools = {tool.name: tool for tool in gateway.list_tools()}
        assert set(tools) == {
            "get_document_outline",
            "read_document_section",
            "search_documents",
        }
        assert "query" in tools["search_documents"].input_schema["properties"]
        result = SecurityAgentRunner(
            gateway=gateway, backend=_DocumentMcpBackend()
        ).run(
            SecurityAgentTask(
                "stdio-agent-test", "Check the documented interface-token invariant."
            )
        )
        assert result.steps[0].response["ok"] is True
        assert result.steps[0].response["result"]["evidence"]
        assert result.conclusion.verdict == "protected"
        assert gateway.metadata()["transport"] == "stdio"

    assert verify_event_journal(audit_path)
