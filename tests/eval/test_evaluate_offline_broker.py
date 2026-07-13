from __future__ import annotations

import json
from pathlib import Path

from tests.helpers import write_jsonl


def _underflow_dp() -> dict:
    return {
        "id": "dp-CVE-2022-0185-underflow-001",
        "cve_id": "CVE-2022-0185",
        "source_refs": ["CVE-2022-0185:S2"],
        "subsystem": "Linux kernel fs_context / legacy_parse_param",
        "vuln_type": "integer_underflow_oob_write",
        "trigger_observation": "length check exists before copying user-controlled parameter into fixed-size buffer",
        "hypothesis": "length check may be bypassed by integer underflow or wraparound, allowing out-of-bounds write",
        "recommended_actions": [
            {"type": "DATAFLOW_QUERY", "goal": "trace user-controlled parameter length into guard and copy sink"},
            {"type": "CFG_DOMINATOR_CHECK", "goal": "verify whether the guard dominates the copy sink"},
            {"type": "AST_PATTERN", "goal": "detect subtraction-based remaining-size check before copy"},
            {"type": "CUSTOM_STATIC_ANALYZER", "goal": "check unsigned underflow in limit - constant - size expression"},
        ],
        "evidence_required": [
            "user-controlled parameter length",
            "length check expression",
            "sink location",
        ],
        "deprioritize_when": ["addition-based upper-bound check constrains size plus length before copy"],
        "confidence": 0.88,
    }


def _cow_dp() -> dict:
    return {
        "id": "dp-CVE-2016-5195-cow-race-001",
        "cve_id": "CVE-2016-5195",
        "source_refs": ["CVE-2016-5195:S1"],
        "subsystem": "Linux kernel memory management / copy-on-write",
        "vuln_type": "cow_race_unauthorized_write",
        "trigger_observation": "read-only private memory mapping can be reached by a write path while another path invalidates or discards the mapped page",
        "hypothesis": "COW breakage race may allow unauthorized write to protected mapping",
        "recommended_actions": [
            {"type": "CALL_GRAPH_TRAVERSAL", "goal": "trace write path to COW or page fault handling"},
            {"type": "LIFECYCLE_ANALYSIS", "goal": "analyze mapping page lifecycle across invalidation and write or refault sequence"},
        ],
        "evidence_required": ["mapping is private and read-only", "write path can target the mapped region"],
        "deprioritize_when": ["mapping is not private or read-only"],
        "confidence": 0.86,
    }


def _write_fixtures(tmp_path: Path) -> tuple[Path, Path]:
    dp_path = tmp_path / "decision_points.jsonl"
    write_jsonl(dp_path, [_cow_dp(), _underflow_dp()])

    observations = [
        {
            "id": "obs-underflow-001",
            "observation": "length check exists before copying user-controlled parameter into fixed-size buffer, integer underflow in remaining-size subtraction",
            "subsystem": "Linux kernel fs_context legacy_parse_param",
            "vuln_type": "integer_underflow_oob_write",
            "code_facts": ["user-controlled parameter length", "subtraction underflow", "copy sink after guard"],
            "expected_decision_ids": ["dp-CVE-2022-0185-underflow-001"],
            "expected_action_types": ["DATAFLOW_QUERY", "CFG_DOMINATOR_CHECK", "AST_PATTERN", "CUSTOM_STATIC_ANALYZER"],
            "expected_evidence": ["user-controlled parameter length", "length check expression", "sink location"],
        },
        {
            "id": "obs-cow-001",
            "observation": "read-only private memory mapping reachable by a write path while another path invalidates the mapped page, possible COW race",
            "subsystem": "Linux kernel memory management",
            "vuln_type": "cow_race_unauthorized_write",
            "code_facts": ["private read-only mapping", "write path targets mapping", "COW state not atomically protected"],
            "expected_decision_ids": ["dp-CVE-2016-5195-cow-race-001"],
            "expected_action_types": ["CALL_GRAPH_TRAVERSAL", "LIFECYCLE_ANALYSIS"],
            "expected_evidence": ["mapping is private and read-only", "write path can target the mapped region"],
        },
        {
            "id": "obs-neg-001",
            "observation": "private read-only mappings use normal copy-on-write handling protected by locking and atomic state checks",
            "subsystem": "Linux kernel memory management",
            "vuln_type": "",
            "code_facts": [],
            "expected_decision_ids": [],
            "expected_action_types": [],
            "expected_evidence": [],
        },
    ]
    obs_path = tmp_path / "observations.jsonl"
    write_jsonl(obs_path, observations)
    return dp_path, obs_path


def test_evaluate_offline_broker_generates_report_and_passes(tmp_path: Path) -> None:
    from eval.evaluate_offline_broker import evaluate_offline_broker

    dp_path, obs_path = _write_fixtures(tmp_path)
    output_root = tmp_path / "output"

    report = evaluate_offline_broker(
        observations_path=obs_path,
        decision_point_paths=[dp_path],
        output_root=output_root,
    )

    assert report["summary"]["total_observations"] == 3
    assert report["summary"]["positive_observations"] == 2
    assert report["summary"]["decision_points_loaded"] == 2

    assert report["metrics"]["top1_decision_hit_rate"] == 1.0
    assert report["metrics"]["top3_decision_hit_rate"] == 1.0
    assert report["metrics"]["action_type_hit_rate"] == 1.0
    assert report["metrics"]["wrong_recommendation_rate"] == 0.0
    assert report["summary"]["passed"] is True

    json_report = output_root / "broker_eval_report.json"
    md_report = output_root / "broker_eval_report.md"
    assert json_report.exists()
    assert md_report.exists()
    parsed = json.loads(json_report.read_text(encoding="utf-8"))
    assert parsed["metrics"]["top3_decision_hit_rate"] == 1.0
    assert "obs-underflow-001" in md_report.read_text(encoding="utf-8")

    underflow_result = next(item for item in report["per_observation"] if item["id"] == "obs-underflow-001")
    assert underflow_result["top1_ids"] == ["dp-CVE-2022-0185-underflow-001"]
    assert underflow_result["wrong"] is False

    negative_result = next(item for item in report["per_observation"] if item["id"] == "obs-neg-001")
    assert negative_result["strong_ids"] == []
    assert negative_result["wrong"] is False


def test_evaluate_offline_broker_fails_when_wrong_recommendations_exceed_threshold(tmp_path: Path) -> None:
    from eval.evaluate_offline_broker import evaluate_offline_broker

    dp_path = tmp_path / "decision_points.jsonl"
    write_jsonl(dp_path, [_cow_dp()])

    # negative observation with no safety marker but cow-like wording -> likely strong false trigger
    observations = [
        {
            "id": "obs-neg-false",
            "observation": "read-only private memory mapping reachable by a write path while another path invalidates the mapped page",
            "subsystem": "Linux kernel memory management",
            "vuln_type": "cow_race_unauthorized_write",
            "code_facts": ["private read-only mapping", "write path targets mapping"],
            "expected_decision_ids": [],
            "expected_action_types": [],
            "expected_evidence": [],
        }
    ]
    obs_path = tmp_path / "observations.jsonl"
    write_jsonl(obs_path, observations)

    report = evaluate_offline_broker(
        observations_path=obs_path,
        decision_point_paths=[dp_path],
        output_root=tmp_path / "output",
    )

    # this negative observation triggers a strong cow match -> wrong_recommendation_rate = 1.0
    assert report["metrics"]["wrong_recommendation_rate"] == 1.0
    assert report["summary"]["passed"] is False
