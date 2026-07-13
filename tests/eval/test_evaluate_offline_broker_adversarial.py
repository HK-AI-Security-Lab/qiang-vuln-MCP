from __future__ import annotations

import json
from pathlib import Path

from tests.helpers import write_jsonl


def _cow_dp() -> dict:
    return {
        "id": "dp-CVE-2016-5195-cow-race-001",
        "cve_id": "CVE-2016-5195",
        "source_refs": ["CVE-2016-5195:S1"],
        "subsystem": "Linux kernel memory management / copy-on-write",
        "vuln_type": "cow_race_unauthorized_write",
        "trigger_observation": "read-only private mapping can be reached by write path while another path invalidates page",
        "hypothesis": "COW race can allow unauthorized write",
        "recommended_actions": [
            {"type": "CALL_GRAPH_TRAVERSAL", "goal": "trace write path"},
            {"type": "LIFECYCLE_ANALYSIS", "goal": "analyze mapping lifecycle"},
        ],
        "evidence_required": ["private read-only mapping", "write path races with invalidation"],
        "deprioritize_when": ["transition is protected by locking"],
        "confidence": 0.86,
    }


def _underflow_dp() -> dict:
    return {
        "id": "dp-CVE-2022-0185-underflow-001",
        "cve_id": "CVE-2022-0185",
        "source_refs": ["CVE-2022-0185:S2"],
        "subsystem": "Linux kernel fs_context / legacy_parse_param",
        "vuln_type": "integer_underflow_oob_write",
        "trigger_observation": "subtraction-based length check before copy can underflow",
        "hypothesis": "underflow bypasses guard and reaches copy sink",
        "recommended_actions": [
            {"type": "DATAFLOW_QUERY", "goal": "trace user-controlled length"},
            {"type": "CFG_DOMINATOR_CHECK", "goal": "check guard dominance"},
        ],
        "evidence_required": ["length check expression", "copy sink location"],
        "deprioritize_when": ["addition-based check dominates sink"],
        "confidence": 0.88,
    }


def test_evaluate_offline_broker_adversarial_generates_report_and_passes(tmp_path: Path) -> None:
    from eval.evaluate_offline_broker_adversarial import evaluate_offline_broker_adversarial

    dp_path = tmp_path / "decision_points.jsonl"
    write_jsonl(dp_path, [_cow_dp(), _underflow_dp()])

    observations = [
        {
            "id": "adv-pos-cow",
            "category": "positive",
            "observation": "read-only private mapping reached by write path while invalidation runs",
            "subsystem": "Linux kernel memory management",
            "vuln_type": "cow_race_unauthorized_write",
            "code_facts": ["private mapping", "write path", "invalidation race"],
            "expected_decision_ids": ["dp-CVE-2016-5195-cow-race-001"],
        },
        {
            "id": "adv-pos-underflow",
            "category": "positive",
            "observation": "subtraction-based remaining-size check can underflow before copy",
            "subsystem": "Linux kernel fs_context",
            "vuln_type": "integer_underflow_oob_write",
            "code_facts": ["subtraction underflow", "copy sink after guard"],
            "expected_decision_ids": ["dp-CVE-2022-0185-underflow-001"],
        },
        {
            "id": "adv-neg-sim",
            "category": "similar_negative",
            "observation": "same copy-on-write paths exist but transition is protected by locking and atomic state checks",
            "subsystem": "Linux kernel memory management",
            "vuln_type": "cow_race_unauthorized_write",
            "code_facts": [],
            "expected_decision_ids": [],
            "expect_deprioritize": True,
        },
        {
            "id": "adv-amb",
            "category": "ambiguous",
            "observation": "service unstable under pressure, root cause unknown",
            "subsystem": "unknown subsystem",
            "vuln_type": "",
            "code_facts": ["sporadic failure"],
            "expected_decision_ids": [],
        },
        {
            "id": "adv-conflict",
            "category": "conflict_protected",
            "observation": "write and invalidation overlap resembles COW race, but transition is protected by locking",
            "subsystem": "Linux kernel memory management",
            "vuln_type": "cow_race_unauthorized_write",
            "code_facts": ["write path overlap", "locking present"],
            "expected_decision_ids": [],
            "expect_deprioritize": True,
        },
    ]
    obs_path = tmp_path / "observations.jsonl"
    write_jsonl(obs_path, observations)

    output_root = tmp_path / "output"
    report = evaluate_offline_broker_adversarial(
        observations_path=obs_path,
        decision_point_paths=[dp_path],
        output_root=output_root,
    )

    assert report["summary"]["total_observations"] == 5
    assert report["summary"]["non_positive_observations"] == 3
    assert report["metrics"]["false_positive_rate"] == 0.0
    assert report["metrics"]["deprioritize_success_rate"] == 1.0
    assert report["metrics"]["ambiguous_observation_rate"] == 1.0
    assert report["metrics"]["conflict_handling_rate"] == 1.0
    assert report["metrics"]["high_confidence_wrong_rate"] == 0.0
    assert report["summary"]["passed"] is True

    json_report = output_root / "broker_adversarial_report.json"
    md_report = output_root / "broker_adversarial_report.md"
    assert json_report.exists()
    assert md_report.exists()
    parsed = json.loads(json_report.read_text(encoding="utf-8"))
    assert parsed["metrics"]["conflict_handling_rate"] == 1.0
    assert "adv-conflict" in md_report.read_text(encoding="utf-8")


def test_evaluate_offline_broker_adversarial_fails_on_high_confidence_wrong(tmp_path: Path) -> None:
    from eval.evaluate_offline_broker_adversarial import evaluate_offline_broker_adversarial

    dp_path = tmp_path / "decision_points.jsonl"
    write_jsonl(dp_path, [_cow_dp()])

    observations = [
        {
            "id": "adv-pos-cow",
            "category": "positive",
            "observation": "read-only private mapping reached by write path and invalidation race",
            "subsystem": "Linux kernel memory management",
            "vuln_type": "cow_race_unauthorized_write",
            "code_facts": ["private mapping", "write path", "invalidation race"],
            "expected_decision_ids": ["dp-CVE-2016-5195-cow-race-001"],
        },
        {
            "id": "adv-neg-high-conf-wrong",
            "category": "similar_negative",
            "observation": "read-only private mapping reached by write path while invalidation runs",
            "subsystem": "Linux kernel memory management",
            "vuln_type": "cow_race_unauthorized_write",
            "code_facts": ["private mapping", "write path", "invalidation race"],
            "expected_decision_ids": [],
            "expect_deprioritize": True,
        },
    ]
    obs_path = tmp_path / "observations.jsonl"
    write_jsonl(obs_path, observations)

    report = evaluate_offline_broker_adversarial(
        observations_path=obs_path,
        decision_point_paths=[dp_path],
        output_root=tmp_path / "output",
    )

    assert report["metrics"]["high_confidence_wrong_rate"] > 0.0
    assert report["metrics"]["false_positive_rate"] > 0.0
    assert report["summary"]["passed"] is False
