from __future__ import annotations

import subprocess
import sys
import tomllib
from pathlib import Path

import pytest

import dig_mcp_gateway
import document_knowledge_mcp
import security_agent
import security_code_mcp
from code_knowledge.security_contracts import SecurityEvidence, SourceSpan
from dig_mcp_gateway import (
    EVIDENCE_PROTOCOL_VERSION,
    ProtocolCompatibilityError,
    is_compatible_version,
    load_protocol_manifest,
    protocol_error,
    tool_result,
    validate_evidence,
    validate_tool_result,
)
from document_knowledge_mcp import DocumentKnowledgeMcpService, DocumentMcpContext
from freeze_mcp_protocol import build_manifest
from knowledge.documents import HierarchicalDocumentIndex, parse_document
from sync_release_units import MAPPINGS, check


ROOT = Path(__file__).resolve().parents[2]


def test_three_release_units_follow_semver() -> None:
    assert dig_mcp_gateway.__version__ == "1.6.0"
    assert security_code_mcp.__version__ == "1.3.2"
    assert document_knowledge_mcp.__version__ == "1.3.0"
    assert is_compatible_version("1.9.7", "1.0")
    assert not is_compatible_version("2.0", "1.0")


def test_frozen_manifest_matches_current_tools_and_versions() -> None:
    manifest = load_protocol_manifest()
    assert manifest == build_manifest()
    assert manifest["protocols"] == {
        "tool_result": "1.1",
        "error": "1.0",
        "evidence": "1.0",
    }
    assert "request_id" in manifest["tool_result"]["optional_observability_fields"]
    assert "agent_run_id" in manifest["tool_result"]["optional_observability_fields"]


def test_freeze_cli_reads_canonical_source_not_an_installed_older_gateway() -> None:
    subprocess.run(
        [sys.executable, str(ROOT / "scripts" / "freeze_mcp_protocol.py")],
        cwd=ROOT,
        check=True,
    )


def test_gateway_legacy_import_is_the_same_public_type() -> None:
    assert security_agent.ToolDefinition is dig_mcp_gateway.ToolDefinition
    assert security_agent.StdioMcpToolGateway is dig_mcp_gateway.StdioMcpToolGateway


def test_tool_error_and_code_evidence_validate_against_protocol_1() -> None:
    success = tool_result("find_symbols", ok=True, result={"evidence": []})
    failure = tool_result(
        "find_symbols",
        ok=False,
        error=protocol_error("invalid_input", "pattern is required"),
    )
    validate_tool_result(success, expected_tool="find_symbols")
    validate_tool_result(failure, expected_tool="find_symbols")
    with pytest.raises(ProtocolCompatibilityError, match="unknown error code"):
        protocol_error("new_unpublished_code", "not frozen")

    evidence = SecurityEvidence.create(
        index_id="idx_" + "a" * 64,
        query_id="qry_" + "b" * 64,
        kind="method",
        summary="OnRemoteRequest",
        locations=(SourceSpan(path="stub.cpp", start_line=1, end_line=2),),
        provenance={"provider": "test"},
    ).to_dict()
    assert evidence["schema_version"] == EVIDENCE_PROTOCOL_VERSION
    validate_evidence(evidence)


def test_document_evidence_uses_the_same_frozen_evidence_contract() -> None:
    index = HierarchicalDocumentIndex(
        parse_document(
            "# IPC\nValidate the interface token before dispatch.\n",
            source_uri="security.md",
        )
    )
    context = DocumentMcpContext("protocol-test", tool_budget=1)
    response = DocumentKnowledgeMcpService(
        index=index, contexts={context.run_id: context}
    ).call_tool("search_documents", {"query": "interface token"}, context)
    validate_tool_result(response, expected_tool="search_documents")
    validate_evidence(response["result"]["evidence"][0])


def test_release_pyprojects_pin_compatible_gateway_major() -> None:
    expected = {
        "dig-mcp-gateway": "1.6.0",
        "dig-security-code-mcp": "1.3.2",
        "dig-document-knowledge-mcp": "1.3.0",
    }
    for unit, version in expected.items():
        value = tomllib.loads(
            (ROOT / "packages" / unit / "pyproject.toml").read_text(encoding="utf-8")
        )["project"]
        assert value["name"] == unit
        assert value["version"] == version
        if unit != "dig-mcp-gateway":
            assert "dig-mcp-gateway>=1.0.0,<2.0.0" in value["dependencies"]


def test_self_contained_release_sources_have_no_drift() -> None:
    check(tuple(MAPPINGS))

