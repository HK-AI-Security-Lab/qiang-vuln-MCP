"""RED-first contracts for the reusable offline experiment framework."""

from __future__ import annotations

import json
from pathlib import Path

import pytest

from experiment.framework import (
    CONDITIONS,
    TRACE_REQUIRED_FIELDS,
    Condition,
    ExperimentRunner,
    ExperimentTrace,
    evaluate_traces,
    stable_json_hash,
    validate_trace,
    write_report,
)


def _trace(
    condition_id: str = "C0",
    *,
    verdict: str = "vulnerable",
    retrieval: list[dict[str, str]] | None = None,
    tools: list[dict[str, object]] | None = None,
) -> dict[str, object]:
    return ExperimentTrace.create(
        run_id="run-c0-case-1-r0",
        task_id="case-1",
        condition_id=condition_id,
        repeat=0,
        model={"id": "deterministic-smoke-v1", "hash": "model-hash"},
        prompt={"id": "useriam-v1", "hash": "prompt-hash"},
        harness={"version": "harness-v1", "hash": "harness-hash"},
        config={"tool_budget": 8, "hash": "config-hash"},
        snapshots={
            "source": "source-hash",
            "code": "code-hash",
            "knowledge": "knowledge-hash",
            "run": "run-hash",
        },
        retrieval=list(retrieval or []),
        exposed=[],
        adopted=[],
        hypotheses=[],
        tools=list(tools or []),
        evidence=[{"ref": "source:code-hash:case.cpp", "claim": "ReadInterfaceToken"}],
        claims=[{"text": "interface token validation is missing"}],
        verdict=verdict,
        token_usage=3,
        latency_ms=0,
        errors=[],
        result_kind="deterministic contract/smoke result",
    ).to_dict()


def _knowledge_ref(card_id: str, *, snapshot_hash: str = "knowledge-hash") -> dict[str, str]:
    return {
        "kind": "knowledge",
        "ref": "knowledge:{}:{}".format(snapshot_hash, card_id),
        "snapshot_hash": snapshot_hash,
    }


def test_trace_has_all_required_fields_and_canonical_hash() -> None:
    trace = _trace()

    assert set(TRACE_REQUIRED_FIELDS).issubset(trace)
    assert validate_trace(trace) == []
    assert trace["trace_hash"] == stable_json_hash(
        {key: value for key, value in trace.items() if key != "trace_hash"}
    )
    assert json.dumps(trace, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def test_trace_validation_rejects_wall_clock_and_missing_field() -> None:
    trace = _trace()
    trace.pop("claims")
    trace["wall_clock_time"] = "2026-07-20T12:00:00Z"

    errors = validate_trace(trace)

    assert any("claims" in error for error in errors)
    assert any("wall_clock" in error for error in errors)


def test_trace_rejects_nested_label_leaks() -> None:
    with pytest.raises(ValueError, match="forbidden"):
        ExperimentTrace.create(
            run_id="run-c0-case-1-r0",
            task_id="case-1",
            condition_id="C0",
            repeat=0,
            model={"id": "deterministic-smoke-v1", "hash": "model-hash"},
            prompt={"id": "useriam-v1", "hash": "prompt-hash"},
            harness={"version": "harness-v1", "hash": "harness-hash"},
            config={"tool_budget": 8, "hash": "config-hash"},
            snapshots={"source": "source", "code": "code", "knowledge": "knowledge", "run": "run"},
            retrieval=[{"nested": {"ground_truth": "leaked"}}],
            exposed=[],
            adopted=[],
            hypotheses=[],
            tools=[],
            evidence=[],
            claims=[],
            verdict="inconclusive",
            token_usage=0,
            latency_ms=0,
            errors=[],
            result_kind="deterministic contract/smoke result",
        )


def test_trace_rejects_expected_knowledge_ids_leak() -> None:
    with pytest.raises(ValueError, match="forbidden"):
        ExperimentTrace.create(
            run_id="run-c2-case-1-r0",
            task_id="case-1",
            condition_id="C2",
            repeat=0,
            model={"id": "deterministic-smoke-v1", "hash": "model-hash"},
            prompt={"id": "useriam-v1", "hash": "prompt-hash"},
            harness={"version": "harness-v1", "hash": "harness-hash"},
            config={"tool_budget": 8, "hash": "config-hash"},
            snapshots={"source": "source", "code": "code", "knowledge": "knowledge", "run": "run"},
            retrieval=[{"nested": {"expected_knowledge_ids": ["controller-only-card"]}}],
            exposed=[],
            adopted=[],
            hypotheses=[],
            tools=[],
            evidence=[],
            claims=[],
            verdict="inconclusive",
            token_usage=0,
            latency_ms=0,
            errors=[],
            result_kind="deterministic contract/smoke result",
        )


def test_trace_preserves_retrieval_order_and_normalizes_unordered_fields() -> None:
    common = {
        "run_id": "run-c0-case-1-r0",
        "task_id": "case-1",
        "condition_id": "C0",
        "repeat": 0,
        "model": {"hash": "model-hash", "id": "deterministic-smoke-v1"},
        "prompt": {"hash": "prompt-hash", "id": "useriam-v1"},
        "harness": {"hash": "harness-hash", "version": "harness-v1"},
        "config": {"hash": "config-hash", "tool_budget": 8},
        "snapshots": {"run": "run", "knowledge": "knowledge", "code": "code", "source": "source"},
        "exposed": [],
        "adopted": [],
        "hypotheses": [],
        "evidence": [],
        "claims": [],
        "verdict": "inconclusive",
        "token_usage": 0,
        "latency_ms": 0,
        "errors": [],
        "result_kind": "deterministic contract/smoke result",
    }
    first = ExperimentTrace.create(
        **common,
        retrieval=[
            {"id": "b", "metadata": {"z": 1, "a": 2, "timestamp": "2026-07-20T00:00:00Z"}},
            {"id": "a", "metadata": {"created_at": "2025-01-01T00:00:00Z", "a": 1}},
        ],
        tools=[{"name": "b"}, {"name": "a"}],
    ).to_dict()
    second = ExperimentTrace.create(
        **common,
        retrieval=[
            {"metadata": {"a": 1, "updated_at": "2030-01-01T00:00:00Z"}, "id": "a"},
            {"metadata": {"a": 2, "z": 1, "timestamp": "1999-01-01T00:00:00Z"}, "id": "b"},
        ],
        tools=[{"name": "a"}, {"name": "b"}],
    ).to_dict()
    same_retrieval_different_unordered_tools = ExperimentTrace.create(
        **common,
        retrieval=[
            {"id": "b", "metadata": {"z": 1, "a": 2, "timestamp": "1999-01-01T00:00:00Z"}},
            {"id": "a", "metadata": {"updated_at": "2030-01-01T00:00:00Z", "a": 1}},
        ],
        tools=[{"name": "a"}, {"name": "b"}],
    ).to_dict()

    assert [item["id"] for item in first["retrieval"]] == ["b", "a"]
    assert [item["id"] for item in second["retrieval"]] == ["a", "b"]
    assert first["trace_hash"] != second["trace_hash"]
    assert first["trace_hash"] == same_retrieval_different_unordered_tools["trace_hash"]
    assert "timestamp" not in json.dumps(first)
    assert "created_at" not in json.dumps(first)


def test_retrieval_rank_is_preserved_for_recall_at_k() -> None:
    trace = _trace(
        "C2",
        retrieval=[
            _knowledge_ref("z-correct"),
            _knowledge_ref("a-wrong"),
            _knowledge_ref("b-wrong"),
            _knowledge_ref("c-wrong"),
        ],
    )
    truth = [
        {
            "case_id": "case-1",
            "verdict": "vulnerable",
            "expected_code_evidence": ["ReadInterfaceToken"],
            "expected_knowledge_ids": ["z-correct"],
        }
    ]

    metrics = evaluate_traces([trace], truth)["conditions"]["C2"]

    assert metrics["per_case"][0]["retrieved_knowledge_ids"] == [
        "z-correct",
        "a-wrong",
        "b-wrong",
        "c-wrong",
    ]
    assert metrics["knowledge_recall_at_k"] == 1.0


def test_nested_mcp_retrieved_refs_preserve_candidate_rank() -> None:
    ranked = [
        _knowledge_ref("z-rank-1"),
        _knowledge_ref("a-rank-2"),
    ]

    trace = _trace(
        "C2",
        retrieval=ranked,
        tools=[
            {
                "name": "search_knowledge",
                "retrieved_refs": ranked,
                "exposed_refs": ranked,
            }
        ],
    )

    assert [
        item["ref"] for item in trace["tools"][0]["retrieved_refs"]
    ] == [
        "knowledge:knowledge-hash:z-rank-1",
        "knowledge:knowledge-hash:a-rank-2",
    ]


def test_conditions_fix_c0_to_c4_capability_matrix() -> None:
    assert [condition.condition_id for condition in CONDITIONS] == ["C0", "C1", "C2", "C3", "C4"]
    assert Condition.by_id("C0").allowed_tools == ("read_source_file",)
    assert Condition.by_id("C1").allowed_tools == (
        "read_source_file",
        "read_function",
        "get_call_graph",
    )
    assert Condition.by_id("C2").allowed_tools == (
        "read_source_file",
        "search_knowledge",
        "get_knowledge_card",
    )
    assert Condition.by_id("C3").routing_mode == "ungated"
    assert Condition.by_id("C4").routing_mode == "gated"


def test_generic_runner_orders_conditions_tasks_and_repeats() -> None:
    def run_case(condition: Condition, task_id: str, repeat: int) -> dict[str, object]:
        trace = _trace(condition.condition_id)
        trace.update(
            {
                "run_id": "{}-{}-{}".format(condition.condition_id, task_id, repeat),
                "task_id": task_id,
                "repeat": repeat,
            }
        )
        trace["trace_hash"] = stable_json_hash(
            {key: value for key, value in trace.items() if key != "trace_hash"}
        )
        return trace

    traces = ExperimentRunner(run_case=run_case).run(["case-b", "case-a"], repeats=1)

    assert [(trace["condition_id"], trace["task_id"]) for trace in traces] == [
        (condition.condition_id, task_id)
        for condition in CONDITIONS
        for task_id in ("case-a", "case-b")
    ]


def test_evaluator_uses_registered_primary_comparison_and_thresholds() -> None:
    ground_truth = [
        {
            "case_id": "case-1",
            "verdict": "vulnerable",
            "expected_code_evidence": ["ReadInterfaceToken"],
            "sample_origin": "upstream_patch_pair",
        },
        {
            "case_id": "case-2",
            "verdict": "not_vulnerable",
            "expected_code_evidence": ["GetDescriptor"],
            "sample_origin": "synthetic_variant",
        },
    ]
    traces = [
        _trace("C0", verdict="inconclusive"),
        {**_trace("C0", verdict="inconclusive"), "task_id": "case-2"},
        _trace("C4", verdict="vulnerable"),
        {**_trace("C4", verdict="not_vulnerable"), "task_id": "case-2"},
    ]
    traces[1]["evidence"] = [{"ref": "source:code-hash:case.cpp", "claim": "GetDescriptor"}]
    traces[2]["evidence"] = [{"ref": "source:code-hash:case.cpp", "claim": "ReadInterfaceToken"}]
    traces[3]["evidence"] = [{"ref": "source:code-hash:case.cpp", "claim": "GetDescriptor"}]

    report = evaluate_traces(traces, ground_truth)

    assert report["primary_comparison"] == "C4_vs_C0"
    assert report["conditions"]["C0"]["correct_with_complete_evidence_rate"] == 0.0
    assert report["conditions"]["C4"]["correct_with_complete_evidence_rate"] == 1.0
    assert report["pre_registration_pass"] is True
    assert report["thresholds"]["minimum_improvement_pp"] == 15.0
    assert report["thresholds"]["maximum_fixed_negative_fp_regression_pp"] == 5.0


def test_evaluator_leaves_knowledge_correctness_not_evaluable_without_gold_ids() -> None:
    truth = [
        {
            "case_id": "case-1",
            "verdict": "vulnerable",
            "expected_code_evidence": ["ReadInterfaceToken"],
        }
    ]
    c0 = _trace("C0")
    c2 = _trace("C2")
    c2["tools"] = [{"name": "search_knowledge"}]
    c2["retrieval"] = [{"kind": "source_path", "ref": "source:code-hash:case.cpp"}]
    c2["adopted"] = [{"kind": "source_path", "ref": "source:code-hash:case.cpp"}]

    report = evaluate_traces([c0, c2], truth)

    for condition_id in ("C0", "C2"):
        metrics = report["conditions"][condition_id]
        assert metrics["knowledge_recall_at_k"] is None
        assert metrics["knowledge_precision_at_k"] is None
        assert metrics["correct_knowledge_adoption_rate"] is None
        assert metrics["incorrect_knowledge_adoption_rate"] is None
        assert metrics["adoption_given_exposure_rate"] is None
        assert metrics["evidence_complete_given_adoption_rate"] is None
    c2_case = report["conditions"]["C2"]["per_case"][0]
    assert c2_case["expected_knowledge_ids"] is None
    assert c2_case["knowledge_retrieved_correct"] is None
    assert c2_case["knowledge_adopted_correct"] is None
    assert c2_case["knowledge_adopted_incorrect"] is None


def test_evaluator_scores_expected_ids_and_counts_wrong_adoption_separately() -> None:
    truth = [
        {
            "case_id": "case-1",
            "verdict": "vulnerable",
            "expected_code_evidence": ["ReadInterfaceToken"],
            "expected_knowledge_ids": ["expected-card"],
        }
    ]
    trace = _trace("C2")
    trace["retrieval"] = [_knowledge_ref("wrong-card")]
    trace["exposed"] = [_knowledge_ref("wrong-card")]
    trace["adopted"] = [_knowledge_ref("wrong-card")]

    metrics = evaluate_traces([trace], truth)["conditions"]["C2"]

    assert metrics["knowledge_recall_at_k"] == 0.0
    assert metrics["knowledge_precision_at_k"] == 0.0
    assert metrics["correct_knowledge_adoption_rate"] == 0.0
    assert metrics["incorrect_knowledge_adoption_rate"] == 1.0
    case = metrics["per_case"][0]
    assert case["expected_knowledge_ids"] == ["expected-card"]
    assert case["retrieved_knowledge_ids"] == ["wrong-card"]
    assert case["exposed_knowledge_ids"] == ["wrong-card"]
    assert case["adopted_knowledge_ids"] == ["wrong-card"]
    assert case["knowledge_retrieved_correct"] is False
    assert case["knowledge_adopted_correct"] is False
    assert case["knowledge_adopted_incorrect"] is True


def test_evaluator_counts_unknown_knowledge_candidate_in_precision_denominator() -> None:
    truth = [
        {
            "case_id": "case-1",
            "verdict": "vulnerable",
            "expected_code_evidence": ["ReadInterfaceToken"],
            "expected_knowledge_ids": ["expected-card"],
        }
    ]
    unknown_ref = "source:legacy-hash:unmapped-rule.md#rule"
    trace = _trace("C2")
    trace["retrieval"] = [
        _knowledge_ref("expected-card"),
        {"kind": "knowledge", "ref": unknown_ref, "snapshot_hash": "legacy-hash"},
    ]

    metrics = evaluate_traces([trace], truth)["conditions"]["C2"]

    assert metrics["knowledge_precision_at_k"] == 0.5
    assert metrics["per_case"][0]["retrieved_knowledge_ids"] == [
        "expected-card",
        "unknown:{}".format(unknown_ref),
    ]


def test_evaluator_ignores_new_card_source_provenance_as_duplicate_candidate() -> None:
    truth = [
        {
            "case_id": "case-1",
            "verdict": "vulnerable",
            "expected_code_evidence": ["ReadInterfaceToken"],
            "expected_knowledge_ids": ["expected-card"],
        }
    ]
    trace = _trace("C2")
    trace["retrieval"] = [
        _knowledge_ref("expected-card"),
        {
            "kind": "knowledge_source",
            "ref": "source:knowledge-hash:rule.md#source",
            "snapshot_hash": "knowledge-hash",
        },
    ]

    metrics = evaluate_traces([trace], truth)["conditions"]["C2"]

    assert metrics["knowledge_precision_at_k"] == 1.0
    assert metrics["per_case"][0]["retrieved_knowledge_ids"] == ["expected-card"]


def test_evaluator_resolves_only_explicit_legacy_source_aliases() -> None:
    locator_suffix = "interface_token_validation.md#native-ipc-request-identity-rule"
    card_id = "useriam-interface-token-native-ipc-rule"
    legacy_ref = {
        "kind": "knowledge",
        "ref": "source:jul20-hash:docs/{}".format(locator_suffix),
        "snapshot_hash": "jul20-hash",
    }
    truth = [
        {
            "case_id": "case-1",
            "verdict": "vulnerable",
            "expected_code_evidence": ["ReadInterfaceToken"],
            "expected_knowledge_ids": [card_id],
        }
    ]
    trace = _trace("C2")
    trace["retrieval"] = [legacy_ref]
    trace["exposed"] = [legacy_ref]
    trace["adopted"] = [legacy_ref]

    without_alias = evaluate_traces([trace], truth)["conditions"]["C2"]
    with_alias = evaluate_traces(
        [trace],
        truth,
        legacy_knowledge_aliases={locator_suffix: card_id},
    )["conditions"]["C2"]

    assert without_alias["knowledge_recall_at_k"] == 0.0
    assert with_alias["knowledge_recall_at_k"] == 1.0
    assert with_alias["per_case"][0]["adopted_knowledge_ids"] == [card_id]


def test_evaluator_uses_phase_specific_conditional_denominators() -> None:
    truth = [
        {
            "case_id": "case-1",
            "verdict": "vulnerable",
            "expected_code_evidence": ["ReadInterfaceToken"],
            "expected_knowledge_ids": ["card-1"],
        },
        {
            "case_id": "case-2",
            "verdict": "vulnerable",
            "expected_code_evidence": ["ReadInterfaceToken"],
            "expected_knowledge_ids": ["card-2"],
        },
    ]
    c2_first = _trace("C2")
    c2_first["retrieval"] = [_knowledge_ref("card-1")]
    c2_first["exposed"] = [_knowledge_ref("card-1")]
    c2_first["adopted"] = [_knowledge_ref("card-1")]
    c2_second = {**_trace("C2"), "task_id": "case-2"}
    c2_second["retrieval"] = [_knowledge_ref("card-2")]
    c3_first = _trace("C3")
    c3_first["retrieval"] = [_knowledge_ref("card-1")]
    c3_second = {**_trace("C3"), "task_id": "case-2"}
    c3_second["retrieval"] = [_knowledge_ref("card-2")]

    report = evaluate_traces(
        [c2_first, c2_second, c3_first, c3_second],
        truth,
    )

    c2 = report["conditions"]["C2"]
    assert c2["correct_knowledge_adoption_rate"] == 0.5
    assert c2["adoption_given_exposure_rate"] == 1.0
    assert c2["evidence_complete_given_adoption_rate"] == 1.0
    assert report["conditions"]["C3"]["adoption_given_exposure_rate"] is None
    assert report["conditions"]["C3"]["evidence_complete_given_adoption_rate"] is None


def test_evaluator_reports_c4_vs_c3_router_effect() -> None:
    truth = [
        {
            "case_id": "case-1",
            "verdict": "vulnerable",
            "expected_code_evidence": ["ReadInterfaceToken"],
            "expected_knowledge_ids": ["card-1"],
        },
        {
            "case_id": "case-2",
            "verdict": "vulnerable",
            "expected_code_evidence": ["ReadInterfaceToken"],
            "expected_knowledge_ids": ["card-2"],
        },
    ]
    c3_first = _trace("C3")
    c3_first["retrieval"] = [_knowledge_ref("card-1")]
    c3_first["adopted"] = [_knowledge_ref("card-1")]
    c3_second = {**_trace("C3"), "task_id": "case-2", "evidence": []}
    c4_first = _trace("C4")
    c4_first["retrieval"] = [_knowledge_ref("card-1")]
    c4_first["adopted"] = [_knowledge_ref("card-1")]
    c4_second = {**_trace("C4"), "task_id": "case-2"}
    c4_second["retrieval"] = [_knowledge_ref("card-2")]
    c4_second["adopted"] = [_knowledge_ref("card-2")]

    report = evaluate_traces([c3_first, c3_second, c4_first, c4_second], truth)

    assert report["primary_comparison"] == "C4_vs_C0"
    assert report["router_effect"]["comparison"] == "C4_vs_C3"
    assert report["router_effect"]["knowledge_recall_at_k_delta_pp"] == 50.0
    assert report["router_effect"]["correct_knowledge_adoption_delta_pp"] == 50.0
    assert report["router_effect"]["correct_with_complete_evidence_delta_pp"] == 50.0


def test_report_writer_is_deterministic_and_writes_json_and_markdown(tmp_path: Path) -> None:
    report = evaluate_traces(
        [_trace()],
        [
            {
                "case_id": "case-1",
                "verdict": "vulnerable",
                "expected_code_evidence": ["ReadInterfaceToken"],
                "sample_origin": "upstream_patch_pair",
            }
        ],
    )

    paths = write_report(report, tmp_path)

    assert paths["json"].exists()
    assert paths["markdown"].exists()
    assert json.loads(paths["json"].read_text(encoding="utf-8"))["report_hash"] == report["report_hash"]


def test_report_writer_includes_c4_vs_c3_router_effect(tmp_path: Path) -> None:
    truth = [
        {
            "case_id": "case-1",
            "verdict": "vulnerable",
            "expected_code_evidence": ["ReadInterfaceToken"],
            "expected_knowledge_ids": ["card-1"],
        }
    ]
    c3 = _trace("C3")
    c4 = _trace("C4")
    for trace in (c3, c4):
        trace["retrieval"] = [_knowledge_ref("card-1")]
        trace["adopted"] = [_knowledge_ref("card-1")]
    report = evaluate_traces([c3, c4], truth)

    markdown = write_report(report, tmp_path)["markdown"].read_text(encoding="utf-8")

    assert "## Router effect" in markdown
    assert "`C4_vs_C3`" in markdown
    assert "Knowledge recall @k delta" in markdown
    assert "Correct knowledge adoption delta" in markdown
