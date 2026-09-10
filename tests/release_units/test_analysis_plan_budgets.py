from __future__ import annotations

from pathlib import Path

import pytest

from dig_mcp_gateway import (
    AnalysisProfile,
    AnalysisProfileError,
    SecurityIntelligenceConfig,
    SecurityIntelligenceSession,
    build_execution_plan,
)


def _repository(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    (root / "main.py").write_text("print('ok')\n", encoding="utf-8")
    return root


def test_execution_plan_reports_explicit_tool_budgets(tmp_path: Path) -> None:
    plan = build_execution_plan(
        _repository(tmp_path),
        AnalysisProfile("off", {}),
        code_tool_budget=21,
        document_tool_budget=13,
    )

    assert plan.to_dict()["budgets"] == {
        "code_tools": 21,
        "document_tools": 13,
    }


def test_session_dry_run_uses_session_budgets_without_creating_workspace(
    tmp_path: Path,
) -> None:
    workspace = tmp_path / "workspace"
    session = SecurityIntelligenceSession(
        SecurityIntelligenceConfig(
            repository_root=_repository(tmp_path),
            workspace_root=workspace,
            analysis_profile=AnalysisProfile("off", {}),
            code_tool_budget=17,
            document_tool_budget=9,
        )
    )

    assert session.dry_run().budgets == {"code_tools": 17, "document_tools": 9}
    assert not workspace.exists()


def test_execution_plan_rejects_invalid_budgets(tmp_path: Path) -> None:
    with pytest.raises(AnalysisProfileError, match="positive integer"):
        build_execution_plan(_repository(tmp_path), code_tool_budget=0)
