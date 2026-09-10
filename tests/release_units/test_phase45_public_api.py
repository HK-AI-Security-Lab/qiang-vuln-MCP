from __future__ import annotations

from pathlib import Path

import pytest

import dig_mcp_gateway as gateway
from dig_mcp_gateway.analysis_profiles import (
    AnalysisProfile,
    AnalysisProfileError,
    build_execution_plan,
)


def test_gateway_sdk_exports_joern_and_document_session_surface() -> None:
    assert gateway.SecurityIntelligenceSession
    assert gateway.SecurityIntelligenceConfig
    assert gateway.JoernWorkerLease
    assert "SemgrepProvider" not in gateway.__all__
    assert "CodeQLProvider" not in gateway.__all__
    assert "TreeSitterProvider" not in gateway.__all__
    assert "normalize_sarif" not in gateway.__all__
    assert not hasattr(gateway, "SemgrepProvider")


def test_execution_plan_only_registers_joern_and_documents(tmp_path: Path) -> None:
    repository = tmp_path / "repo"
    repository.mkdir()
    (repository / "app.cpp").write_text("int main() { return 0; }\n", encoding="utf-8")
    profile = AnalysisProfile.from_mapping(
        {
            "name": "joern-docs",
            "services": {
                "joern": {"activation": "eager", "topology": "configured"},
                "documents": {"activation": "eager", "topology": "embedded"},
            },
        }
    )

    plan = build_execution_plan(repository, profile)

    assert [item.service for item in plan.services] == ["documents", "joern"]
    joern = next(item for item in plan.services if item.service == "joern")
    assert joern.available is True
    assert "prepare_joern_index" in joern.actions


def test_semgrep_is_not_a_profile_service(tmp_path: Path) -> None:
    with pytest.raises(AnalysisProfileError, match="unknown analyzer services"):
        AnalysisProfile.from_mapping(
            {
                "name": "provider-aware",
                "services": {
                    "semgrep": {"activation": "eager", "topology": "embedded"},
                },
            }
        )


def test_execution_plan_rejects_unknown_registered_service(tmp_path: Path) -> None:
    repository = tmp_path / "repo"
    repository.mkdir()
    with pytest.raises(AnalysisProfileError, match="unknown available services"):
        build_execution_plan(repository, "small", available_services={"unknown"})
