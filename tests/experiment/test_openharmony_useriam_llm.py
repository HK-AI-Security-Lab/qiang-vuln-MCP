from __future__ import annotations

import json
from pathlib import Path

from experiment.openharmony_useriam.backend import DeterministicSmokeBackend
from experiment.openharmony_useriam.openai_backend import OpenAICompatibleConfig
from experiment.openharmony_useriam.runner import run_llm_benchmark


PROJECT_ROOT = Path(__file__).resolve().parents[2]
DATASET_ROOT = PROJECT_ROOT / "data" / "eval" / "openharmony_useriam_interface_token"


def test_llm_benchmark_runs_the_full_grid_with_a_configured_backend(tmp_path: Path) -> None:
    config = OpenAICompatibleConfig(
        api_key="test-key",
        base_url="https://yunwu.example/v1",
        model="MiniMax-M2.5",
        max_completion_tokens=64,
    )

    summary = run_llm_benchmark(
        dataset_root=DATASET_ROOT,
        output_root=tmp_path / "llm-run",
        provider_config=config,
        backend_factory=DeterministicSmokeBackend,
    )
    traces = [
        json.loads(line)
        for line in Path(summary["traces_path"]).read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]

    assert summary["run_count"] == 50
    assert summary["model"]["id"] == "MiniMax-M2.5"
    assert summary["result_kind"] == "llm benchmark result"
    assert len(traces) == 50
    assert {trace["model"]["id"] for trace in traces} == {"MiniMax-M2.5"}
    assert {trace["result_kind"] for trace in traces} == {"llm benchmark result"}
