from __future__ import annotations

from pathlib import Path

import pytest

from dig_mcp_gateway.analyzers import (
    AnalyzerError,
    AnalyzerRegistry,
    AnalyzerRequest,
    AnalyzerResult,
)
from dig_mcp_gateway.scheduler import (
    AnalyzerJob,
    AnalyzerScheduler,
    ComponentScope,
    component_jobs,
)


class _FixtureProvider:
    service = "semgrep"

    def availability(self):
        return True, ""

    def analyze(self, request):
        return AnalyzerResult(
            self.service,
            "ok",
            diagnostics=(str(request.options.get("component", "")),),
        )


def _request(tmp_path: Path) -> AnalyzerRequest:
    repository = tmp_path / "repo"
    repository.mkdir()
    return AnalyzerRequest(repository, tmp_path / "workspace", "run")


def test_component_jobs_preserve_order_and_scope(tmp_path: Path) -> None:
    request = _request(tmp_path)
    jobs = component_jobs(
        ("semgrep",),
        request,
        (
            ComponentScope("api", ("src/api/**",)),
            ComponentScope("core", ("src/core/**",), ("**/generated/**",)),
        ),
    )
    scheduler = AnalyzerScheduler(
        AnalyzerRegistry((_FixtureProvider(),)), max_workers=2, memory_mb=1024
    )

    results = scheduler.run(jobs)

    assert [item.diagnostics[0] for item in results] == ["api", "core"]
    assert jobs[1].request.include_paths == ("src/core/**",)
    assert jobs[1].request.exclude_paths == ("**/generated/**",)


def test_scheduler_rejects_jobs_above_resource_or_queue_limits(tmp_path: Path) -> None:
    request = _request(tmp_path)
    scheduler = AnalyzerScheduler(
        AnalyzerRegistry((_FixtureProvider(),)), memory_mb=256, max_queued_jobs=1
    )

    with pytest.raises(AnalyzerError, match="memory capacity"):
        scheduler.run((AnalyzerJob("semgrep", request, memory_mb=512),))
    with pytest.raises(AnalyzerError, match="max_queued_jobs"):
        scheduler.run(
            (
                AnalyzerJob("semgrep", request, memory_mb=128),
                AnalyzerJob("semgrep", request, memory_mb=128),
            )
        )
