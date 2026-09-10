"""Tests for the OpenHarmony RQ1 source-ablation experiment."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

pytest.skip(
    "PENDING: legacy OpenHarmony RQ1 experiment awaits the knowledge MCP harness framework",
    allow_module_level=True,
)

from experiment.openharmony_rq1.load import OpenHarmonyRQ1Dataset
from experiment.openharmony_rq1.runner import run_condition, run_smoke
from experiment.openharmony_rq1.schema import CONDITIONS, TRACE_REQUIRED_FIELDS, validate_trace


PROJECT_ROOT = Path(__file__).resolve().parents[2]
DATASET_ROOT = PROJECT_ROOT / "tests" / "fixtures" / "legacy" / "eval" / "openharmony_source_ablation"


@pytest.fixture(scope="module")
def dataset() -> OpenHarmonyRQ1Dataset:
    return OpenHarmonyRQ1Dataset(DATASET_ROOT, project_root=PROJECT_ROOT)


def test_dataset_has_four_isolated_tasks(dataset: OpenHarmonyRQ1Dataset) -> None:
    assert dataset.manifest["dataset_id"] == "openharmony_source_ablation"
    assert len(dataset.cases) == 4
    assert len(dataset.ground_truth) == 4
    assert {case["task_id"] for case in dataset.cases} == {
        row["task_id"] for row in dataset.ground_truth
    }
    assert all("gold_keywords" not in case for case in dataset.cases)
    assert all("gold_source_refs" not in case for case in dataset.cases)


def test_fragment_source_slices_are_complete_and_disjoint(dataset: OpenHarmonyRQ1Dataset) -> None:
    slices = {
        source_type: dataset.fragments_for(source_type)
        for source_type in ("commit_diff", "issue", "postmortem")
    }
    assert {source_type: len(rows) for source_type, rows in slices.items()} == {
        "commit_diff": 4,
        "issue": 4,
        "postmortem": 4,
    }
    fragment_ids = [
        row["fragment_id"]
        for rows in slices.values()
        for row in rows
    ]
    assert len(fragment_ids) == len(set(fragment_ids)) == 12


def test_s0_has_no_kb_or_grounded_answer(
    dataset: OpenHarmonyRQ1Dataset, tmp_path: Path
) -> None:
    traces = run_condition(dataset=dataset, condition_id="S0", output_root=tmp_path / "out")
    assert len(traces) == 4
    assert all(trace["grounded"] is False for trace in traces)
    assert all(trace["citations"] == [] for trace in traces)
    assert all(trace["pipeline_stats"]["rules"] == 0 for trace in traces)


def test_doc_condition_builds_subsystem_knowledge_and_grounded_traces(
    dataset: OpenHarmonyRQ1Dataset, tmp_path: Path
) -> None:
    traces = run_condition(dataset=dataset, condition_id="S_doc", output_root=tmp_path / "out")
    assert len(traces) == 4
    assert all(trace["pipeline_stats"]["docs"] == 4 for trace in traces)
    assert all(trace["pipeline_stats"]["rules"] >= 4 for trace in traces)
    assert all(trace["grounded"] is True for trace in traces)
    assert all(validate_trace(trace) == [] for trace in traces)


def test_all_conditions_produce_24_deterministic_traces(tmp_path: Path) -> None:
    summary = run_smoke(output_root=tmp_path / "out", project_root=PROJECT_ROOT)
    assert summary["run_count"] == 24
    assert Path(summary["report_json"]).exists()
    assert Path(summary["report_markdown"]).exists()
    traces = [
        json.loads(line)
        for line in Path(summary["traces_path"]).read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert {(trace["condition_id"], trace["task_id"]) for trace in traces} == {
        (condition_id, case_id)
        for condition_id in CONDITIONS
        for case_id in ("oh-rq1-arkui", "oh-rq1-dsoftbus", "oh-rq1-graphic", "oh-rq1-useriam")
    }
    for trace in traces:
        assert trace["token_usage"] is None
        assert trace["result_kind"] == "deterministic contract/smoke result"
        for field in TRACE_REQUIRED_FIELDS:
            assert field in trace


def test_doc_condition_is_reproducible(
    dataset: OpenHarmonyRQ1Dataset, tmp_path: Path
) -> None:
    first = run_condition(dataset=dataset, condition_id="S_doc", output_root=tmp_path / "first")
    second = run_condition(dataset=dataset, condition_id="S_doc", output_root=tmp_path / "second")
    first_by_task = {trace["task_id"]: trace for trace in first}
    second_by_task = {trace["task_id"]: trace for trace in second}
    for task_id in first_by_task:
        assert first_by_task[task_id]["knowledge_snapshot_hash"] == second_by_task[task_id]["knowledge_snapshot_hash"]
        assert first_by_task[task_id]["citations"] == second_by_task[task_id]["citations"]
