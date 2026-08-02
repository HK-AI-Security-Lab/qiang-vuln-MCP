"""RED-first end-to-end contracts for the offline UserIAM C0-C4 experiment."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import pytest

import experiment.openharmony_useriam.runner as useriam_runner
from code_knowledge.source_access import capture_source_snapshot, repository_identity
from experiment.framework import TRACE_REQUIRED_FIELDS, validate_trace
from experiment.openharmony_useriam import (
    FORBIDDEN_AGENT_MARKERS,
    FORBIDDEN_AGENT_FIELDS,
    load_useriam_cases,
    run_smoke,
    validate_agent_visible_artifacts,
)
from experiment.openharmony_useriam.backend import analyze_visible_source
from experiment.openharmony_useriam.runner import (
    REGISTERED_AGENT_VISIBLE_SOURCE_HASH,
    build_visible_code_graph,
    derive_source_facts,
)
from experiment.openharmony_useriam.visibility import (
    sanitize_useriam_mcp_response,
    validate_useriam_agent_value,
)
from experiment.openharmony_rq1.useriam_dataset import DatasetValidationError


PROJECT_ROOT = Path(__file__).resolve().parents[2]
DATASET_ROOT = PROJECT_ROOT / "data" / "eval" / "openharmony_useriam_interface_token"
EXPECTED_KNOWLEDGE_CARD_ID = "useriam-interface-token-native-ipc-rule"
CONTROLLER_ONLY_KNOWLEDGE_FIELDS = (
    "expected_knowledge_ids",
    "knowledge_applicable_because",
    "invalid_when_evidence",
    "expected_static_facts",
)
DOTTED_FORBIDDEN_FIELDS = (
    "expected.code.evidence",
    "expected.knowledge.ids",
    "knowledge.applicable.because",
    "invalid.when.evidence",
    "expected.static.facts",
)


def _read_jsonl(path: Path) -> list[dict[str, object]]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def test_case_loader_exposes_only_agent_and_knowledge_visible_inputs() -> None:
    cases = load_useriam_cases(DATASET_ROOT)

    assert len(cases) == 10
    assert all("ground_truth" not in case.to_agent_task() for case in cases)
    assert all("patch" not in case.to_agent_task() for case in cases)
    assert all("provenance" not in case.to_agent_task() for case in cases)
    assert all(case.source_path.startswith("snapshots/") for case in cases)


def test_agent_visible_artifacts_reject_forbidden_ground_truth_material() -> None:
    validate_agent_visible_artifacts(DATASET_ROOT)

    text = "\n".join(
        path.read_text(encoding="utf-8")
        for root in (DATASET_ROOT / "agent_visible", DATASET_ROOT / "knowledge_visible")
        for path in sorted(root.rglob("*"))
        if path.is_file()
    ).casefold()
    assert all(field.casefold() not in text for field in FORBIDDEN_AGENT_FIELDS)
    assert all(marker.casefold() not in text for marker in FORBIDDEN_AGENT_MARKERS)


def test_controller_only_knowledge_fields_are_registered_as_forbidden() -> None:
    assert set(CONTROLLER_ONLY_KNOWLEDGE_FIELDS).issubset(FORBIDDEN_AGENT_FIELDS)


@pytest.mark.parametrize("field", CONTROLLER_ONLY_KNOWLEDGE_FIELDS)
def test_visible_artifact_validator_rejects_controller_only_knowledge_fields(
    tmp_path: Path, field: str
) -> None:
    copied = tmp_path / "dataset"
    shutil.copytree(DATASET_ROOT / "agent_visible", copied / "agent_visible")
    shutil.copytree(DATASET_ROOT / "knowledge_visible", copied / "knowledge_visible")
    cases_path = copied / "agent_visible" / "cases.jsonl"
    rows = _read_jsonl(cases_path)
    rows[0]["metadata"] = {field: ["controller-only"]}
    cases_path.write_text(
        "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="prohibited"):
        validate_agent_visible_artifacts(copied)


@pytest.mark.parametrize("field", DOTTED_FORBIDDEN_FIELDS)
def test_visible_artifact_validator_rejects_dotted_forbidden_fields(
    tmp_path: Path, field: str
) -> None:
    copied = tmp_path / "dataset"
    shutil.copytree(DATASET_ROOT / "agent_visible", copied / "agent_visible")
    shutil.copytree(DATASET_ROOT / "knowledge_visible", copied / "knowledge_visible")
    cases_path = copied / "agent_visible" / "cases.jsonl"
    rows = _read_jsonl(cases_path)
    rows[0]["metadata"] = {field: ["controller-only"]}
    cases_path.write_text(
        "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="prohibited"):
        validate_agent_visible_artifacts(copied)


@pytest.mark.parametrize("field", CONTROLLER_ONLY_KNOWLEDGE_FIELDS)
def test_visible_artifact_validator_rejects_controller_only_knowledge_field_text(
    tmp_path: Path, field: str
) -> None:
    copied = tmp_path / "dataset"
    shutil.copytree(DATASET_ROOT / "agent_visible", copied / "agent_visible")
    shutil.copytree(DATASET_ROOT / "knowledge_visible", copied / "knowledge_visible")
    knowledge_path = copied / "knowledge_visible" / "interface_token_validation.md"
    knowledge_path.write_text(
        knowledge_path.read_text(encoding="utf-8") + "\n{}\n".format(field),
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="prohibited"):
        validate_agent_visible_artifacts(copied)


def test_visible_artifact_validator_rejects_injected_label_marker(tmp_path: Path) -> None:
    copied = tmp_path / "dataset"
    shutil.copytree(DATASET_ROOT / "agent_visible", copied / "agent_visible")
    shutil.copytree(DATASET_ROOT / "knowledge_visible", copied / "knowledge_visible")
    target = copied / "agent_visible" / "snapshots" / "case-s01.cpp"
    target.write_text(
        target.read_text(encoding="utf-8") + "\n// f599649d62ae7dfc99863c4a48df7023a00ce0fe\n",
        encoding="utf-8",
    )

    with pytest.raises(ValueError, match="prohibited"):
        validate_agent_visible_artifacts(copied)


def test_visible_artifact_validator_rejects_nested_forbidden_field_name(tmp_path: Path) -> None:
    copied = tmp_path / "dataset"
    shutil.copytree(DATASET_ROOT / "agent_visible", copied / "agent_visible")
    shutil.copytree(DATASET_ROOT / "knowledge_visible", copied / "knowledge_visible")
    cases_path = copied / "agent_visible" / "cases.jsonl"
    first = json.loads(cases_path.read_text(encoding="utf-8").splitlines()[0])
    first["metadata"] = {"upstream_artifact": {"patch": "hidden"}}
    cases_path.write_text(json.dumps(first) + "\n", encoding="utf-8")

    with pytest.raises(ValueError, match="prohibited"):
        validate_agent_visible_artifacts(copied)


def test_useriam_mcp_adapter_removes_raw_provenance_before_agent_input() -> None:
    response = {
        "request_id": "request",
        "schema_version": "1.0",
        "snapshot_hash": "snapshot",
        "result": {
            "content": "void entry() {}",
            "provenance": {
                "path": "snapshots/case.cpp",
                "source_commit": "f599649d62ae7dfc99863c4a48df7023a00ce0fe",
            },
        },
    }

    sanitized = sanitize_useriam_mcp_response(response)

    validate_useriam_agent_value(sanitized)
    assert "provenance" not in json.dumps(sanitized)
    assert sanitized["result"]["source_reference"]["path"] == "snapshots/case.cpp"


def test_visible_graph_derives_lexical_on_remote_request_edges() -> None:
    cases = load_useriam_cases(DATASET_ROOT)
    graph = build_visible_code_graph(DATASET_ROOT / "agent_visible", cases)
    root_id = "oh-useriam-ipc-001:OnRemoteRequest"

    call_graph = graph.get_call_graph(root_id, direction="forward", depth=1)

    assert any(
        edge["source_id"] == root_id and edge["target_id"].endswith(":OnResultStub")
        for edge in call_graph["edges"]
    )
    assert all("ground_truth" not in entity["source"] for entity in call_graph["nodes"])


def test_visible_graph_is_bound_to_the_agent_visible_snapshot() -> None:
    agent_root = DATASET_ROOT / "agent_visible"
    graph = build_visible_code_graph(agent_root, load_useriam_cases(DATASET_ROOT))

    assert graph.repository_identity == repository_identity(agent_root)
    assert graph.source_snapshot_hash == capture_source_snapshot(agent_root).content_hash


def test_registered_repeat_and_visible_source_snapshot_are_pinned(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="repeat_count"):
        run_smoke(dataset_root=DATASET_ROOT, output_root=tmp_path / "repeat", repeats=2)

    copied = tmp_path / "dataset"
    shutil.copytree(DATASET_ROOT, copied)
    changed = copied / "agent_visible" / "snapshots" / "case-s01.cpp"
    changed.write_text(changed.read_text(encoding="utf-8") + "\n// local drift\n", encoding="utf-8")

    with pytest.raises(ValueError, match="source snapshot drift"):
        run_smoke(dataset_root=copied, output_root=tmp_path / "drift")
    assert REGISTERED_AGENT_VISIBLE_SOURCE_HASH


def test_run_validates_controller_schema_only_after_agent_grid(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    copied = tmp_path / "dataset"
    shutil.copytree(DATASET_ROOT, copied)
    truth_path = copied / "ground_truth_only" / "ground_truth.jsonl"
    rows = _read_jsonl(truth_path)
    rows[0]["verdict"] = "protected"
    truth_path.write_text(
        "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows),
        encoding="utf-8",
    )
    grid_finished = False

    def finish_grid(
        _: object, __: object, *, repeats: int = 1
    ) -> list[dict[str, object]]:
        nonlocal grid_finished
        assert repeats == 1
        grid_finished = True
        return []

    monkeypatch.setattr(useriam_runner.ExperimentRunner, "run", finish_grid)

    with pytest.raises(DatasetValidationError, match="verdict"):
        run_smoke(dataset_root=copied, output_root=tmp_path / "run")
    assert grid_finished is True


def test_smoke_backend_requires_local_descriptor_comparison_for_protection() -> None:
    decisions = {
        case_id: analyze_visible_source(
            (DATASET_ROOT / "agent_visible" / "snapshots" / filename).read_text(encoding="utf-8")
        )[0]
        for case_id, filename in {
            "wrong-local-descriptor": "case-s02.cpp",
            "pre-dispatch-local-descriptor": "case-s05.cpp",
            "delegated-pre-dispatch-check": "case-s06.cpp",
        }.items()
    }

    assert decisions == {
        "wrong-local-descriptor": "vulnerable",
        "pre-dispatch-local-descriptor": "protected",
        "delegated-pre-dispatch-check": "protected",
    }


def test_other_class_qualified_descriptor_is_not_local_protection() -> None:
    source = """
int32_t Handler::OnRemoteRequest(uint32_t code, MessageParcel &data)
{
    std::u16string expected = OtherCallback::GetDescriptor();
    std::u16string incoming = data.ReadInterfaceToken();
    if (expected != incoming) {
        return -1;
    }
    return code == 1 ? Handle(data) : -2;
}
"""

    assert analyze_visible_source(source)[0] == "vulnerable"
    assert "input validated" not in derive_source_facts(source)


def test_unrelated_function_descriptor_check_does_not_protect_on_remote_request() -> None:
    source = """
int32_t Handler::ValidateUnrelated(MessageParcel &data)
{
    if (data.ReadInterfaceToken() != Descriptor()) {
        return -1;
    }
    return 0;
}

int32_t Handler::OnRemoteRequest(uint32_t code, MessageParcel &data)
{
    return code == 1 ? Dispatch(data) : -2;
}
"""

    assert analyze_visible_source(source)[0] == "vulnerable"
    assert "input validated" not in derive_source_facts(source)


def test_derive_source_facts_marks_only_local_descriptor_gates_validated() -> None:
    facts_by_case = {
        case_id: derive_source_facts(
            (DATASET_ROOT / "agent_visible" / "snapshots" / filename).read_text(encoding="utf-8")
        )
        for case_id, filename in {
            "wrong-local-descriptor": "case-s02.cpp",
            "pre-dispatch-local-descriptor": "case-s05.cpp",
            "delegated-pre-dispatch-check": "case-s06.cpp",
        }.items()
    }

    assert "input validated" not in facts_by_case["wrong-local-descriptor"]
    assert "input validated" in facts_by_case["pre-dispatch-local-descriptor"]
    assert "input validated" in facts_by_case["delegated-pre-dispatch-check"]


def test_c3_ungated_and_c4_gated_exposure_adoption_and_decision_differ(
    tmp_path: Path,
) -> None:
    traces = _read_jsonl(
        Path(run_smoke(dataset_root=DATASET_ROOT, output_root=tmp_path / "run")["traces_path"])
    )

    def trace(condition_id: str, case_id: str) -> dict[str, object]:
        return next(
            trace
            for trace in traces
            if trace["condition_id"] == condition_id and trace["task_id"] == case_id
        )

    protected_c3 = trace("C3", "oh-useriam-ipc-s05")
    protected_c4 = trace("C4", "oh-useriam-ipc-s05")
    vulnerable_c4 = trace("C4", "oh-useriam-ipc-s01")
    wrong_descriptor_c4 = trace("C4", "oh-useriam-ipc-s02")
    risk_ref = "interface_token_validation.md#native-ipc-request-identity-rule"
    card_ref = ":{}".format(EXPECTED_KNOWLEDGE_CARD_ID)

    assert any(card_ref in item["ref"] for item in protected_c3["retrieval"])
    assert any(card_ref in item["ref"] for item in protected_c3["exposed"])
    assert any(
        item["ref"].startswith("knowledge:") and card_ref in item["ref"]
        for item in protected_c3["adopted"]
    )
    assert any(
        risk_ref in evidence["ref"]
        for tool in protected_c3["tools"]
        for evidence in tool["evidence_refs"]
    )
    assert any(card_ref in item["ref"] for item in protected_c4["retrieval"])
    assert protected_c4["exposed"] == []
    assert protected_c4["adopted"] == []
    assert protected_c3["verdict"] == "vulnerable"
    assert protected_c4["verdict"] == "protected"
    assert any(card_ref in item["ref"] for item in vulnerable_c4["exposed"])
    assert vulnerable_c4["verdict"] == "vulnerable"
    assert any(card_ref in item["ref"] for item in wrong_descriptor_c4["exposed"])
    assert any(
        item["ref"].startswith("knowledge:") and card_ref in item["ref"]
        for item in wrong_descriptor_c4["adopted"]
    )
    assert wrong_descriptor_c4["verdict"] == "vulnerable"


def test_smoke_runs_ten_cases_under_all_five_conditions_with_schema_valid_traces(
    tmp_path: Path,
) -> None:
    summary = run_smoke(dataset_root=DATASET_ROOT, output_root=tmp_path / "run")
    traces = _read_jsonl(Path(summary["traces_path"]))

    assert len(traces) == 50
    assert {
        (trace["condition_id"], trace["task_id"], trace["repeat"])
        for trace in traces
    } == {
        (condition_id, case_id, 0)
        for condition_id in ("C0", "C1", "C2", "C3", "C4")
        for case_id in {
            "oh-useriam-ipc-001",
            "oh-useriam-ipc-002",
            "oh-useriam-ipc-s01",
            "oh-useriam-ipc-s02",
            "oh-useriam-ipc-s03",
            "oh-useriam-ipc-s04",
            "oh-useriam-ipc-s05",
            "oh-useriam-ipc-s06",
            "oh-useriam-ipc-s07",
            "oh-useriam-ipc-s08",
        }
    }
    for trace in traces:
        assert set(TRACE_REQUIRED_FIELDS).issubset(trace)
        assert validate_trace(trace) == []
        assert trace["result_kind"] == "deterministic contract/smoke result"

    assert Path(summary["report_json"]).is_file()
    assert Path(summary["report_markdown"]).is_file()
    assert len(summary["report"]["conditions"]) == 5
    assert isinstance(summary["report"]["pre_registration_pass"], bool)


def test_smoke_is_reproducible_without_wall_clock_time(tmp_path: Path) -> None:
    first = run_smoke(dataset_root=DATASET_ROOT, output_root=tmp_path / "first")
    second = run_smoke(dataset_root=DATASET_ROOT, output_root=tmp_path / "second")

    assert first["traces_hash"] == second["traces_hash"]
    assert first["report"]["report_hash"] == second["report"]["report_hash"]
    assert "2026-" not in Path(first["traces_path"]).read_text(encoding="utf-8")


def test_conditions_use_the_harness_mcp_capability_matrix(tmp_path: Path) -> None:
    summary = run_smoke(dataset_root=DATASET_ROOT, output_root=tmp_path / "run")
    traces = _read_jsonl(Path(summary["traces_path"]))
    tools_by_condition = {
        condition_id: {
            tool["name"]
            for trace in traces
            if trace["condition_id"] == condition_id
            for tool in trace["tools"]
        }
        for condition_id in ("C0", "C1", "C2", "C3", "C4")
    }

    assert tools_by_condition["C0"] == {"read_source_file"}
    assert tools_by_condition["C1"] == {"read_source_file", "read_function", "get_call_graph"}
    assert tools_by_condition["C2"] == {"read_source_file", "search_knowledge"}
    assert tools_by_condition["C3"] == {"read_source_file", "retrieve_for_state"}
    assert tools_by_condition["C4"] == {"read_source_file", "retrieve_for_state"}
    assert {
        tool["arguments"]["routing_mode"]
        for trace in traces
        if trace["condition_id"] == "C3"
        for tool in trace["tools"]
        if tool["name"] == "retrieve_for_state"
    } == {"ungated"}
    assert {
        tool["arguments"]["routing_mode"]
        for trace in traces
        if trace["condition_id"] == "C4"
        for tool in trace["tools"]
        if tool["name"] == "retrieve_for_state"
    } == {"gated"}


def test_evaluator_reports_all_registered_metrics_without_forcing_threshold_success(
    tmp_path: Path,
) -> None:
    report = run_smoke(dataset_root=DATASET_ROOT, output_root=tmp_path / "run")["report"]

    for condition in ("C0", "C1", "C2", "C3", "C4"):
        metrics = report["conditions"][condition]
        assert metrics["evaluable_count"] == 10
        for name in (
            "top3_hit_rate",
            "verdict_accuracy",
            "evidence_completion_rate",
            "correct_with_complete_evidence_rate",
            "knowledge_recall_at_k",
            "knowledge_precision_at_k",
            "correct_knowledge_adoption_rate",
            "incorrect_knowledge_adoption_rate",
            "adoption_given_exposure_rate",
            "evidence_complete_given_adoption_rate",
            "knowledge_adoption_rate",
            "tool_calls",
            "token_usage",
            "latency_ms",
        ):
            assert name in metrics
    for condition in ("C0", "C1"):
        assert report["conditions"][condition]["knowledge_recall_at_k"] is None
        assert report["conditions"][condition]["correct_knowledge_adoption_rate"] is None
    assert report["primary_comparison"] == "C4_vs_C0"
    assert "C3_vs_C0" in report["secondary_comparisons"]
    assert report["router_effect"]["comparison"] == "C4_vs_C3"
    assert "knowledge_recall_at_k_delta_pp" in report["router_effect"]
    assert "correct_knowledge_adoption_delta_pp" in report["router_effect"]
    assert "correct_with_complete_evidence_delta_pp" in report["router_effect"]
    assert report["thresholds"]["minimum_improvement_pp"] == 15.0
    assert report["thresholds"]["maximum_fixed_negative_fp_regression_pp"] == 5.0
    wrong_descriptor_c4 = next(
        item
        for item in report["conditions"]["C4"]["per_case"]
        if item["task_id"] == "oh-useriam-ipc-s02"
    )
    assert wrong_descriptor_c4["verdict_correct"] is True
    assert wrong_descriptor_c4["evidence_complete"] is True
    assert wrong_descriptor_c4["knowledge_retrieved"] is True
    assert wrong_descriptor_c4["knowledge_adopted"] is True
    assert wrong_descriptor_c4["expected_knowledge_ids"] == [EXPECTED_KNOWLEDGE_CARD_ID]
    assert wrong_descriptor_c4["retrieved_knowledge_ids"] == [EXPECTED_KNOWLEDGE_CARD_ID]
    assert wrong_descriptor_c4["exposed_knowledge_ids"] == [EXPECTED_KNOWLEDGE_CARD_ID]
    assert wrong_descriptor_c4["adopted_knowledge_ids"] == [EXPECTED_KNOWLEDGE_CARD_ID]
    assert wrong_descriptor_c4["knowledge_retrieved_correct"] is True
    assert wrong_descriptor_c4["knowledge_adopted_correct"] is True
    assert wrong_descriptor_c4["knowledge_adopted_incorrect"] is False
