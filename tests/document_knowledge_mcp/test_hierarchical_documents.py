from __future__ import annotations

import json

from document_knowledge_mcp import DocumentKnowledgeMcpService, DocumentMcpContext
from knowledge.documents import HierarchicalDocumentIndex, parse_document
from security_agent import SecurityAgentTask
from security_agent.model_loop import AgentState
from security_agent.openai_backend import OpenAIResponsesSecurityBackend


def test_markdown_keeps_parent_context_and_version_is_only_a_soft_hint() -> None:
    sections = parse_document(
        """---
title: Install and security guide
version: 2.4
---
# Architecture
Shared context for every release.
## Native IPC
Validate the interface token before dispatch.
### Version notes
The same invariant also applies to nearby releases.
""",
        source_uri="docs/v2.4/security.md",
    )
    index = HierarchicalDocumentIndex(sections)

    rows = index.search("interface token dispatch", version_hint="9.9")

    assert len(sections) == 2
    assert rows[0]["heading_path"] == ["Architecture", "Native IPC"]
    assert "Version notes" in index.read_section(rows[0]["section_id"])["text"]


def test_document_mcp_returns_preview_then_bounded_parent_section() -> None:
    index = HierarchicalDocumentIndex(
        parse_document(
            "# IPC\nA receiver validates its local descriptor before request dispatch.\n",
            source_uri="ipc.md",
        )
    )
    context = DocumentMcpContext("run-1", tool_budget=3)
    service = DocumentKnowledgeMcpService(index=index, contexts={context.run_id: context})

    search = service.call_tool("search_documents", {"query": "receiver descriptor"}, context)
    section_id = search["result"]["evidence"][0]["data"]["section_id"]
    read = service.call_tool(
        "read_document_section", {"section_id": section_id, "max_chars": 100}, context
    )

    assert search["ok"] and "preview" in search["result"]["evidence"][0]["data"]
    assert search["request_id"].startswith("req_")
    assert search["parent_request_id"] is None
    assert search["status"] == "ok"
    assert search["duration_ms"] >= 0
    assert search["evidence_refs"] == [
        search["result"]["evidence"][0]["evidence_id"]
    ]
    assert search["provenance"][0]["source"]["section_id"] == section_id
    ranking = search["result"]["evidence"][0]["data"]["ranking"]
    assert ranking["algorithm"] == "okapi_bm25"
    assert ranking["bm25_score"] > 0
    assert read["ok"] and "validates" in read["result"]["evidence"][0]["data"]["text"]


class _FunctionCall:
    type = "function_call"
    name = "search_documents"
    arguments = json.dumps(
        {
            "query": "IPC token gate",
            "top_k": 3,
            "schema_version": "1.0",
            "intent": "search_security_requirement",
            "intent_detail": "Find the documented IPC security invariant.",
            "expected_signal": "A receiver-side token validation requirement.",
            "previous_observation_effect": "initial",
            "dependent_evidence_ids": [],
        }
    )


class _Response:
    output = [_FunctionCall()]


class _Responses:
    def __init__(self) -> None:
        self.request = None

    def create(self, **request):
        self.request = request
        return _Response()


class _Client:
    def __init__(self) -> None:
        self.responses = _Responses()


def test_api_backend_can_choose_document_or_code_tools_without_fixed_order() -> None:
    client = _Client()
    backend = OpenAIResponsesSecurityBackend(
        tool_names=("search_documents", "read_document_section", "find_symbols"),
        client=client,
    )

    action = backend.decide(
        AgentState(SecurityAgentTask("task-1", "Audit an IPC request receiver."))
    )

    assert action.name == "search_documents"
    assert action.receipt.valid
    assert action.receipt.intent == "search_security_requirement"
    search_tool = next(
        tool for tool in client.responses.request["tools"]
        if tool["name"] == "search_documents"
    )
    assert search_tool["strict"] is True
    assert set(search_tool["parameters"]["required"]) == set(
        search_tool["parameters"]["properties"]
    )
    assert search_tool["parameters"]["properties"]["intent_detail"]["maxLength"] == 160
    assert {tool["name"] for tool in client.responses.request["tools"]} == {
        "search_documents",
        "read_document_section",
        "find_symbols",
        "submit_security_conclusion",
    }


def test_empty_response_policy_preserves_document_tool_shapes() -> None:
    index = HierarchicalDocumentIndex(
        parse_document("# IPC\nSecret guidance.\n", source_uri="ipc.md")
    )
    context = DocumentMcpContext("empty-run", tool_budget=3)
    service = DocumentKnowledgeMcpService(
        index=index,
        contexts={context.run_id: context},
        response_policy="empty",
    )

    search = service.call_tool("search_documents", {"query": "secret"}, context)
    read = service.call_tool(
        "read_document_section", {"section_id": "does-not-exist"}, context
    )
    outline = service.call_tool(
        "get_document_outline", {"document_id": "does-not-exist"}, context
    )

    assert search["ok"] is True
    assert search["result"] == {"query": "secret", "evidence": []}
    assert search["evidence_refs"] == []
    assert read["ok"] is True and read["result"] == {"evidence": []}
    assert outline["ok"] is True
    assert outline["result"] == {"document_id": "does-not-exist", "sections": []}