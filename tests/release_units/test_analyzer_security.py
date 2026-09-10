from __future__ import annotations

from pathlib import Path

import pytest

from dig_mcp_gateway.analyzers import AnalyzerError, AnalyzerRequest
from dig_mcp_gateway.repo_index import SyntaxObservation
from dig_mcp_gateway.scheduler import ComponentScope


def test_run_ids_and_path_scopes_cannot_escape_workspace_or_repository(
    tmp_path: Path,
) -> None:
    repository = tmp_path / "repo"
    repository.mkdir()

    with pytest.raises(AnalyzerError, match="run_id"):
        AnalyzerRequest(repository, tmp_path / "workspace", "../../escape")
    with pytest.raises(AnalyzerError, match="repository-relative"):
        AnalyzerRequest(
            repository,
            tmp_path / "workspace",
            "safe-run",
            include_paths=("../outside/**",),
        )
    with pytest.raises(AnalyzerError, match="component scope"):
        ComponentScope("../component", ("src/**",))


def test_dot_prefixed_repository_paths_are_preserved() -> None:
    observation = SyntaxObservation(
        ".config/security.py", "function", "check", 1
    )

    assert observation.path == ".config/security.py"
