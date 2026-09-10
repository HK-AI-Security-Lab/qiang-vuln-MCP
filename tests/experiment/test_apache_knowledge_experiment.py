"""Tests for Apache path-normalization knowledge experiment."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from experiment.apache_path_norm.deterministic_agent import run_deterministic_audit
from experiment.apache_path_norm.evaluate import evaluate_traces, write_reports
from experiment.apache_path_norm.load import (
    ApacheExperimentDataset,
    DatasetError,
    find_leak_markers,
)
from experiment.apache_path_norm.runner import run_experiment, run_smoke
from experiment.apache_path_norm.schema import (
    CONDITIONS,
    TRACE_REQUIRED_FIELDS,
    VERSIONS,
    validate_trace,
)

PROJECT_ROOT = Path(__file__).resolve().parents[2]
DATASET_ROOT = PROJECT_ROOT / "tests" / "fixtures" / "legacy" / "eval" / "apache_httpd_path_normalization"


@pytest.fixture(scope="module")
def dataset() -> ApacheExperimentDataset:
    return ApacheExperimentDataset(DATASET_ROOT)


def test_manifest_ground_truth_and_trace_schema(dataset: ApacheExperimentDataset) -> None:
    assert dataset.manifest["dataset_id"] == "apache_httpd_path_normalization"
    assert set(dataset.manifest["versions"]) == set(VERSIONS)
    assert {row["target_version"] for row in dataset.ground_truth} == set(VERSIONS)
    for version in VERSIONS:
        case = dataset.case_by_version(version)
        gt = dataset.ground_truth_by_version(version)
        assert case["task_id"] == gt["task_id"]
        assert "cve_ids" in gt
        assert "cve_ids" not in case
        trace = run_deterministic_audit(dataset=dataset, case=case, condition_id="G0")
        assert validate_trace(trace) == []
        for field in TRACE_REQUIRED_FIELDS:
            assert field in trace


def test_g0_exposes_no_knowledge(dataset: ApacheExperimentDataset) -> None:
    case = dataset.case_by_version("2.4.49")
    trace = run_deterministic_audit(dataset=dataset, case=case, condition_id="G0")
    assert trace["knowledge_exposed"] == []
    assert trace["retrieval_events"] == []
    assert trace["knowledge_adopted"] == []


def test_g1_g2_static_only(dataset: ApacheExperimentDataset) -> None:
    case = dataset.case_by_version("2.4.49")
    g1 = run_deterministic_audit(dataset=dataset, case=case, condition_id="G1")
    g2 = run_deterministic_audit(dataset=dataset, case=case, condition_id="G2")
    assert g1["knowledge_exposed"]
    assert g1["retrieval_events"] == []
    assert all(item.get("kind") == "raw" for item in g1["knowledge_exposed"])
    assert g2["knowledge_exposed"]
    assert g2["retrieval_events"] == []
    assert any(item.get("kind") == "decision_point" for item in g2["knowledge_exposed"])


def test_g3_retrieves_from_observation(dataset: ApacheExperimentDataset) -> None:
    case = dataset.case_by_version("2.4.49")
    trace = run_deterministic_audit(dataset=dataset, case=case, condition_id="G3")
    assert trace["retrieval_events"]
    assert trace["retrieval_events"][0]["query"]["observation"] == case["observation_seed"]
    assert trace["knowledge_exposed"]


def test_g4_respects_version_and_protection(dataset: ApacheExperimentDataset) -> None:
    case = dataset.case_by_version("2.4.51")
    trace = run_deterministic_audit(dataset=dataset, case=case, condition_id="G4")
    assert trace["final_verdict"] in {"fixed", "insufficient_evidence"}
    assert trace["final_verdict"] != "vulnerable"
    assert trace["conflict_hints"] or any(
        "protection" in str(c).lower() or "gate" in str(c).lower() for c in trace["claims"]
    )


def test_ground_truth_not_in_agent_visible_inputs(dataset: ApacheExperimentDataset) -> None:
    for version in VERSIONS:
        for condition in CONDITIONS:
            case = dataset.case_by_version(version)
            trace = run_deterministic_audit(
                dataset=dataset, case=case, condition_id=condition
            )
            assert trace["ground_truth_included_in_agent_input"] is False
            visible = json.dumps(trace.get("agent_prompt_preview"), ensure_ascii=False)
            visible += json.dumps(trace.get("knowledge_exposed"), ensure_ascii=False)
            leaks = find_leak_markers(visible)
            assert leaks == [], f"leaks={leaks} for {version}/{condition}"


def test_deterministic_reproducible(dataset: ApacheExperimentDataset) -> None:
    case = dataset.case_by_version("2.4.50")
    a = run_deterministic_audit(dataset=dataset, case=case, condition_id="G2", repeat_index=0)
    b = run_deterministic_audit(dataset=dataset, case=case, condition_id="G2", repeat_index=0)
    keys = [
        "final_verdict",
        "prompt_hash",
        "knowledge_snapshot_hash",
        "knowledge_exposed",
        "claims",
        "token_usage",
    ]
    for key in keys:
        assert a[key] == b[key]


def test_evaluator_tp_fp_and_null_denominator(dataset: ApacheExperimentDataset, tmp_path: Path) -> None:
    traces = []
    for version in VERSIONS:
        case = dataset.case_by_version(version)
        traces.append(run_deterministic_audit(dataset=dataset, case=case, condition_id="G2"))
    report = evaluate_traces(traces, dataset=dataset)
    metrics = report["backends"]["deterministic"]["metrics"]
    assert metrics["run_count"] == 3
    assert metrics["vulnerable_version_recall"] is not None
    assert metrics["average_token_usage"] is None
    # Empty-denominator path: evaluate zero retrieval-condition traces already covered by G2-only.
    assert metrics["knowledge_retrieval_rate"] is None
    paths = write_reports(report, tmp_path / "reports")
    assert paths["json"].exists()
    assert paths["markdown"].exists()
    md = paths["markdown"].read_text(encoding="utf-8")
    assert "Capability boundary" in md
    assert "NOT real LLM" in md or "not real LLM" in md.lower() or "NOT real LLM Agent" in md


def test_smoke_generates_15_traces(tmp_path: Path) -> None:
    summary = run_smoke(output_root=tmp_path / "out", project_root=PROJECT_ROOT)
    assert summary["run_count"] == 15
    traces_path = Path(summary["traces_path"])
    rows = [
        json.loads(line)
        for line in traces_path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]
    assert len(rows) == 15
    pairs = {(r["target_version"], r["condition_id"]) for r in rows}
    expected = {(v, c) for v in VERSIONS for c in CONDITIONS}
    assert pairs == expected
    for row in rows:
        assert row["token_usage"] is None
        assert row["result_kind"] == "deterministic contract/smoke result"


def test_no_fabricated_tokens(dataset: ApacheExperimentDataset) -> None:
    case = dataset.case_by_version("2.4.49")
    for condition in CONDITIONS:
        trace = run_deterministic_audit(dataset=dataset, case=case, condition_id=condition)
        assert trace["token_usage"] is None


def test_missing_dataset_path_errors(tmp_path: Path) -> None:
    with pytest.raises(DatasetError):
        ApacheExperimentDataset(tmp_path / "missing")


def test_corrupt_jsonl_errors(tmp_path: Path) -> None:
    root = tmp_path / "bad"
    (root / "knowledge" / "raw").mkdir(parents=True)
    (root / "knowledge" / "structured").mkdir(parents=True)
    (root / "snapshots" / "2.4.49").mkdir(parents=True)
    (root / "manifest.json").write_text("{}", encoding="utf-8")
    (root / "cases.jsonl").write_text("{not-json\n", encoding="utf-8")
    (root / "ground_truth.jsonl").write_text("{}\n", encoding="utf-8")
    (root / "knowledge" / "raw" / "fragments.md").write_text("# empty\n", encoding="utf-8")
    (root / "knowledge" / "structured" / "rules.yaml").write_text("[]\n", encoding="utf-8")
    (root / "knowledge" / "structured" / "case_cards.jsonl").write_text("", encoding="utf-8")
    (root / "knowledge" / "structured" / "decision_points.jsonl").write_text("", encoding="utf-8")
    (root / "knowledge" / "structured" / "provenance.json").write_text("{}", encoding="utf-8")
    with pytest.raises(DatasetError):
        ApacheExperimentDataset(root)


def test_conditions_differ(dataset: ApacheExperimentDataset) -> None:
    case = dataset.case_by_version("2.4.49")
    traces = {
        c: run_deterministic_audit(dataset=dataset, case=case, condition_id=c)
        for c in CONDITIONS
    }
    exposed_maps = {c: json.dumps(traces[c]["knowledge_exposed"], sort_keys=True) for c in CONDITIONS}
    assert exposed_maps["G0"] != exposed_maps["G1"]
    assert exposed_maps["G1"] != exposed_maps["G2"]
    assert traces["G3"]["retrieval_events"] and not traces["G2"]["retrieval_events"]
    assert traces["G4"]["retrieval_events"]


def test_run_experiment_cli_smoke_count(tmp_path: Path) -> None:
    summary = run_experiment(
        project_root=PROJECT_ROOT,
        output_root=tmp_path / "exp",
        conditions=list(CONDITIONS),
        versions=list(VERSIONS),
        repeats=1,
        backend="deterministic",
    )
    assert summary["run_count"] == 15
    assert Path(summary["report_json"]).exists()
    assert Path(summary["report_markdown"]).exists()
