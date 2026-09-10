from __future__ import annotations

from code_knowledge.security_contracts import (
    EvidenceBundle,
    IndexManifest,
    SecurityEvidence,
    SourceSpan,
)
from document_knowledge_mcp import DocumentKnowledgeMcpService, DocumentMcpContext
from execution_audit import DurableAuditJournal, read_event_journal, verify_event_journal
from knowledge.documents import HierarchicalDocumentIndex, parse_document
from security_code_mcp import SecurityCodeMcpService, SecurityMcpContext


class _Provider:
    provider_name = "fake"
    provider_version = "1"

    def __init__(self) -> None:
        self.value = IndexManifest.create(
            provider="fake",
            provider_version="1",
            repository_identity="repo",
            source_commit="a" * 40,
            source_snapshot_hash="b" * 64,
            artifact_hash="c" * 64,
        )

    def index(self, request):
        return self.value

    def manifest(self, index_id):
        return self.value

    def query(self, query):
        evidence = SecurityEvidence.create(
            index_id=query.index_id,
            query_id=query.query_id,
            kind="method",
            summary="OnRemoteRequest",
            locations=(SourceSpan(path="stub.cpp", start_line=1, end_line=2),),
            data={},
            provenance={"provider": "fake"},
        )
        return EvidenceBundle(query=query, evidence=(evidence,))


def test_direct_document_and_code_mcp_calls_share_correlated_execution_envelopes(
    tmp_path,
) -> None:
    journal_path = tmp_path / "direct-mcp.jsonl"
    journal = DurableAuditJournal(journal_path, task_id="external-agent")
    document_context = DocumentMcpContext("external-agent", tool_budget=2)
    document_service = DocumentKnowledgeMcpService(
        index=HierarchicalDocumentIndex(
            parse_document(
                "# IPC\nValidate the interface token before dispatch.\n",
                source_uri="ipc.md",
            )
        ),
        contexts={document_context.run_id: document_context},
        audit_journal=journal,
    )
    provider = _Provider()
    code_context = SecurityMcpContext(
        "external-agent", provider.value.index_id, tool_budget=2
    )
    code_service = SecurityCodeMcpService(
        provider=provider,
        contexts={(code_context.run_id, code_context.index_id): code_context},
        audit_journal=journal,
    )

    document_response = document_service.call_tool(
        "search_documents", {"query": "interface token"}, document_context
    )
    code_response = code_service.call_tool(
        "find_symbols", {"pattern": "OnRemoteRequest"}, code_context
    )

    assert document_response["ok"]
    assert code_response["ok"]
    assert document_response["agent_run_id"] == document_context.run_id
    assert code_response["agent_run_id"] == code_context.run_id
    for response in (document_response, code_response):
        assert response["protocol_version"] == "1.1"
        assert response["schema_version"] == "1.0"
        assert response["request_id"].startswith("req_")
        assert response["parent_request_id"] is None
        assert response["arguments_digest"].startswith("sha256:")
        assert response["status"] == "ok"
        assert response["duration_ms"] >= 0
        assert response["evidence_refs"] == [
            response["result"]["evidence"][0]["evidence_id"]
        ]
        assert response["provenance"][0]["evidence_refs"] == response["evidence_refs"]

    events = read_event_journal(journal_path)
    assert [event["event_type"] for event in events] == [
        "mcp.tool.started",
        "mcp.tool.completed",
        "mcp.tool.started",
        "mcp.tool.completed",
    ]
    assert events[0]["execution"]["execution_id"] == events[1]["execution"]["execution_id"]
    assert events[2]["execution"]["execution_id"] == events[3]["execution"]["execution_id"]
    assert events[0]["execution"]["execution_id"] != events[2]["execution"]["execution_id"]
    assert events[0]["execution"]["request_id"] == document_response["request_id"]
    assert events[1]["execution"]["request_id"] == document_response["request_id"]
    assert events[1]["execution"]["agent_run_id"] == document_context.run_id
    assert events[2]["execution"]["request_id"] == code_response["request_id"]
    assert events[3]["execution"]["request_id"] == code_response["request_id"]
    assert events[3]["execution"]["agent_run_id"] == code_context.run_id
    assert events[1]["execution"]["arguments_digest"] == document_response[
        "arguments_digest"
    ]
    assert events[3]["execution"]["evidence_refs"] == code_response["evidence_refs"]
    assert events[1]["payload"]["status"] == "ok"
    assert events[1]["execution"]["metadata"]["service"] == "DocumentKnowledgeMcpService"
    assert events[3]["execution"]["metadata"]["service"] == "SecurityCodeMcpService"
    assert verify_event_journal(journal_path)
