from __future__ import annotations

import pytest

from code_knowledge.security_contracts import (
    EvidenceBundle,
    IndexManifest,
    SecurityEvidence,
    SourceSpan,
)
from security_code_mcp import SecurityCodeMcpService, SecurityMcpContext


class FakeProvider:
    provider_name = "fake"
    provider_version = "1"

    def __init__(self) -> None:
        self.query_calls = 0
        self.index_manifest = IndexManifest.create(
            provider="fake",
            provider_version="1",
            repository_identity="repo",
            source_commit="a" * 40,
            source_snapshot_hash="b" * 64,
            artifact_hash="c" * 64,
        )

    def index(self, request):
        return self.index_manifest

    def manifest(self, index_id: str):
        assert index_id == self.index_manifest.index_id
        return self.index_manifest

    def query(self, query):
        self.query_calls += 1
        evidence = SecurityEvidence.create(
            index_id=query.index_id,
            query_id=query.query_id,
            kind="method",
            summary="OnRemoteRequest",
            locations=(SourceSpan(path="stub.cpp", start_line=1, end_line=4),),
            data={"query_kind": query.kind},
            provenance={"provider": "fake"},
        )
        return EvidenceBundle(query=query, evidence=(evidence,))


def test_security_mcp_combines_tools_evidence_scoping_and_budget() -> None:
    provider = FakeProvider()
    context = SecurityMcpContext("run-1", provider.index_manifest.index_id, tool_budget=3)
    service = SecurityCodeMcpService(
        provider=provider,
        contexts={(context.run_id, context.index_id): context},
    )

    found = service.call_tool("find_symbols", {"pattern": "OnRemoteRequest"}, context)
    evidence_id = found["result"]["evidence"][0]["evidence_id"]
    assert found["ok"] is True
    assert found["request_id"].startswith("req_")
    assert found["parent_request_id"] is None
    assert found["agent_run_id"] == context.run_id
    assert found["status"] == "ok"
    assert found["evidence_refs"] == [evidence_id]
    assert found["provenance"] == [
        {"evidence_refs": [evidence_id], "source": {"provider": "fake"}}
    ]
    assert evidence_id.startswith("ev_")
    assert service.call_tool("get_evidence", {"evidence_id": evidence_id}, context)["ok"]
    manifest = service.call_tool("get_index_manifest", {}, context)
    assert manifest["ok"]
    assert manifest["evidence_refs"] == []
    assert manifest["provenance"][0]["source"]["index_id"] == context.index_id
    exhausted = service.call_tool("read_symbol", {"symbol": "OnRemoteRequest"}, context)
    assert exhausted["error"]["message"] == "tool budget is exhausted"
    assert exhausted["status"] == "budget_exhausted"
    retry = service.call_tool(
        "read_symbol",
        {"symbol": "OnRemoteRequest"},
        context,
        parent_request_id=exhausted["request_id"],
    )
    assert retry["request_id"] != exhausted["request_id"]
    assert retry["parent_request_id"] == exhausted["request_id"]
    assert retry["status"] == "budget_exhausted"

    forged = SecurityMcpContext("run-1", context.index_id, tool_budget=3)
    forged_result = service.call_tool("find_symbols", {"pattern": "x"}, forged)
    assert forged_result["ok"] is False
    assert forged_result["status"] == "invalid_request"
    unknown = service.call_tool("raw_cpgql", {"query": "cpg.all"}, context)
    assert unknown["ok"] is False
    assert unknown["status"] == "invalid_request"


def test_new_query_tools_build_bounded_queries() -> None:
    provider = FakeProvider()
    context = SecurityMcpContext("run-2", provider.index_manifest.index_id, tool_budget=10)
    service = SecurityCodeMcpService(
        provider=provider,
        contexts={(context.run_id, context.index_id): context},
    )
    source_tool = next(
        item for item in service.tool_definitions if item["name"] == "read_source_file"
    )
    assert "unique suffix" not in source_tool["description"]
    assert "ends with" in source_tool["description"]

    sinks = service.call_tool("discover_sinks", {"symbol": "OnRemoteRequest"}, context)
    assert sinks["ok"] is True
    assert sinks["result"]["query"]["kind"] == "discover_sinks"
    assert sinks["result"]["query"]["arguments"] == {"symbol": "OnRemoteRequest"}

    source_file = service.call_tool(
        "read_source_file",
        {"path": "services/stub.cpp", "start_line": 10, "end_line": 40},
        context,
    )
    assert source_file["ok"] is True
    assert source_file["result"]["query"]["kind"] == "read_source_file"
    assert source_file["result"]["query"]["arguments"] == {
        "path": "services/stub.cpp",
        "start_line": "10",
        "end_line": "40",
    }

    flow = service.call_tool(
        "get_data_flow",
        {
            "source": "OnRemoteRequest",
            "sink": "strcpy",
            "source_kind": "method",
            "sink_kind": "call",
        },
        context,
    )
    assert flow["ok"] is True
    assert flow["result"]["query"]["arguments"]["source_kind"] == "method"
    assert flow["result"]["query"]["arguments"]["sink_kind"] == "call"


def test_new_query_tools_reject_invalid_arguments() -> None:
    provider = FakeProvider()
    context = SecurityMcpContext("run-3", provider.index_manifest.index_id, tool_budget=10)
    service = SecurityCodeMcpService(
        provider=provider,
        contexts={(context.run_id, context.index_id): context},
    )

    bad_kind = service.call_tool(
        "get_data_flow",
        {"source": "a", "sink": "b", "source_kind": "regex"},
        context,
    )
    assert bad_kind["ok"] is False
    assert "source_kind" in bad_kind["error"]["message"]

    bad_range = service.call_tool(
        "read_source_file",
        {"path": "a.cpp", "start_line": 50, "end_line": 10},
        context,
    )
    assert bad_range["ok"] is False
    assert "end_line" in bad_range["error"]["message"]

    bad_line = service.call_tool(
        "read_source_file",
        {"path": "a.cpp", "start_line": 0},
        context,
    )
    assert bad_line["ok"] is False

    missing = service.call_tool("read_source_file", {}, context)
    assert missing["ok"] is False


def test_empty_response_policy_keeps_protocol_and_hides_provider_evidence() -> None:
    provider = FakeProvider()
    context = SecurityMcpContext("empty-run", provider.index_manifest.index_id, tool_budget=2)
    service = SecurityCodeMcpService(
        provider=provider,
        contexts={(context.run_id, context.index_id): context},
        response_policy="empty",
    )

    found = service.call_tool("find_symbols", {"pattern": "OnRemoteRequest"}, context)
    manifest = service.call_tool("get_index_manifest", {}, context)

    assert found["ok"] is True
    assert found["result"]["query"]["kind"] == "find_symbols"
    assert found["result"]["evidence"] == []
    assert found["evidence_refs"] == []
    assert manifest["ok"] is True
    assert manifest["result"] == {}
    assert provider.query_calls == 0

    with pytest.raises(ValueError, match="response_policy"):
        SecurityCodeMcpService(
            provider=provider,
            contexts={(context.run_id, context.index_id): context},
            response_policy="unknown",
        )