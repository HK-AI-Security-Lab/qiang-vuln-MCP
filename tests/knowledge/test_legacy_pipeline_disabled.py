from __future__ import annotations

import sys

import pytest

import knowledge
from knowledge_mcp.stdio import main as legacy_mcp_main
from pipeline.run_offline_pipeline import main as legacy_pipeline_main


def test_legacy_card_ingestion_is_not_in_public_knowledge_api() -> None:
    assert not hasattr(knowledge, "KnowledgeIngestion")


def test_legacy_knowledge_mcp_requires_explicit_enable_flag(tmp_path) -> None:
    with pytest.raises(SystemExit, match="Legacy Knowledge Card MCP is stopped"):
        legacy_mcp_main(
            [
                "--agent-visible-root",
                str(tmp_path),
                "--context",
                "run:C0:agent",
                "--active-context",
                "run:C0",
            ]
        )


def test_legacy_card_rag_pipeline_requires_explicit_enable_flag(monkeypatch) -> None:
    monkeypatch.setattr(sys, "argv", ["dig-legacy-pipeline"])
    with pytest.raises(SystemExit):
        legacy_pipeline_main()

