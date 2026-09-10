from __future__ import annotations

import json
from pathlib import Path

import pytest

from dig_mcp_gateway.analysis_profiles import (
    AnalysisProfile,
    AnalysisProfileError,
    ServicePolicy,
    apply_service_overrides,
    build_execution_plan,
    builtin_profile,
    inventory_repository,
    recommend_profile,
)
from dig_mcp_gateway.profile_cli import main


def _repository(tmp_path: Path, count: int = 2) -> Path:
    root = tmp_path / "repo"
    root.mkdir()
    for position in range(count):
        (root / "file{}.cpp".format(position)).write_text(
            "int f{}() {{ return {}; }}\n".format(position, position),
            encoding="utf-8",
        )
    ignored = root / ".git"
    ignored.mkdir()
    (ignored / "large.cpp").write_bytes(b"x" * 1024)
    return root


def test_inventory_and_recommendation_are_read_only_and_bounded(tmp_path: Path) -> None:
    repository = _repository(tmp_path)
    before = sorted(path.relative_to(repository) for path in repository.rglob("*"))

    inventory = inventory_repository(repository)
    recommendation = recommend_profile(inventory)

    assert inventory.file_count == 2
    assert inventory.source_file_count == 2
    assert inventory.language_files == {"cpp": 2}
    assert inventory.ignored_directory_count == 1
    assert recommendation.suggested_profile == "small"
    assert sorted(path.relative_to(repository) for path in repository.rglob("*")) == before


def test_manual_profile_overrides_never_follow_recommendation_implicitly(
    tmp_path: Path,
) -> None:
    repository = _repository(tmp_path)
    profile = apply_service_overrides(
        builtin_profile("full"),
        ("documents=off", "joern=lazy:run-shared"),
    )

    plan = build_execution_plan(repository, profile)

    assert plan.profile.name == "full"
    assert plan.recommendation.suggested_profile == "small"
    assert plan.services[0].actions == ("skip",)
    joern = next(item for item in plan.services if item.service == "joern")
    assert joern.actions == ("prepare_index", "await_explicit_activation")
    assert any("remains authoritative" in warning for warning in plan.warnings)


def test_unknown_analyzer_service_is_rejected() -> None:
    with pytest.raises(AnalysisProfileError, match="unknown analyzer services"):
        AnalysisProfile.from_mapping(
            {
                "name": "custom",
                "base": "small",
                "services": {
                    "semgrep": {"activation": "lazy", "topology": "embedded"}
                },
            }
        )


def test_invalid_external_policy_and_override_are_rejected() -> None:
    with pytest.raises(AnalysisProfileError, match="external activation"):
        ServicePolicy("external", "embedded")
    with pytest.raises(AnalysisProfileError, match="SERVICE=ACTIVATION"):
        apply_service_overrides(builtin_profile("full"), ("joern",))


def test_profile_cli_prints_json_without_creating_workspace(
    tmp_path: Path,
    capsys: pytest.CaptureFixture[str],
) -> None:
    repository = _repository(tmp_path)

    main(
        [
            str(repository),
            "--profile",
            "medium",
            "--service",
            "documents=off",
        ]
    )

    value = json.loads(capsys.readouterr().out)
    assert value["selected_profile"]["name"] == "medium"
    assert value["recommendation"]["suggested_profile"] == "small"
    assert not (tmp_path / "workspace").exists()
