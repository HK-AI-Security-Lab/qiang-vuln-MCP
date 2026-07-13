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


def test_evaluate_offline_broker_mutation_generates_report(tmp_path: Path) -> None:
    from eval.evaluate_offline_broker_mutation import evaluate_offline_broker_mutation

    dp_path = tmp_path / "decision_points.jsonl"
    write_jsonl(dp_path, [_cow_dp(), _underflow_dp()])

    observations = [
        {
            "id": "mut-pos-cow",
            "category": "positive_synonym_rewrite",
            "observation": "private readonly mapping written while another thread drops the page, copy-on-write race",
            "subsystem": "kernel memory management",
            "vuln_type": "cow_race_unauthorized_write",
            "code_facts": ["private mapping", "writer races with teardown"],
            "expected_decision_ids": ["dp-CVE-2016-5195-cow-race-001"],
        },
        {
            "id": "mut-prot-cow",
            "category": "protected_synonym_rewrite",
            "observation": "private readonly mapping and write path present, but transition is guarded by a mutex and atomic state machine, not exploitable",
            "subsystem": "kernel memory management",
            "vuln_type": "cow_race_unauthorized_write",
            "code_facts": ["mutex guarded transition"],
            "expected_decision_ids": [],
            "expect_deprioritize": True,
        },
        {
            "id": "mut-amb",
            "category": "ambiguous",
            "observation": "occasional crash under load, no clear root cause",
            "subsystem": "unknown subsystem",
            "vuln_type": "",
            "code_facts": ["sporadic crash"],
            "expected_decision_ids": [],
        },
    ]
    obs_path = tmp_path / "observations.jsonl"
    write_jsonl(obs_path, observations)

    output_root = tmp_path / "output"
    report = evaluate_offline_broker_mutation(
        observations_path=obs_path,
        decision_point_paths=[dp_path],
        output_root=output_root,
    )

    assert report["summary"]["total_observations"] == 3
    assert report["summary"]["positive_observations"] == 1
    assert report["summary"]["protected_observations"] == 1
    assert report["summary"]["ambiguous_observations"] == 1

    json_report = output_root / "broker_mutation_report.json"
    md_report = output_root / "broker_mutation_report.md"
    assert json_report.exists()
    assert md_report.exists()
    parsed = json.loads(json_report.read_text(encoding="utf-8"))
    assert "positive_mutation_hit_rate" in parsed["metrics"]
    assert "failure_attribution" in parsed
    assert "mut-prot-cow" in md_report.read_text(encoding="utf-8")

    pos = next(item for item in report["per_observation"] if item["id"] == "mut-pos-cow")
    assert pos["positive_hit"] is True

    amb = next(item for item in report["per_observation"] if item["id"] == "mut-amb")
    assert amb["strong_ids"] == []


def test_evaluate_offline_broker_mutation_suppresses_protected_synonym_after_fix(tmp_path: Path) -> None:
    from eval.evaluate_offline_broker_mutation import evaluate_offline_broker_mutation

    dp_path = tmp_path / "decision_points.jsonl"
    write_jsonl(dp_path, [_cow_dp()])

    # protected condition rewritten with synonyms NOT in legacy safety markers;
    # the concept-level protection detector must still suppress it.
    observations = [
        {
            "id": "mut-prot-cow-syn",
            "category": "protected_synonym_rewrite",
            "observation": "private readonly mapping and write path are present, but transition is guarded by a mutex and atomic state machine, not exploitable",
            "subsystem": "kernel memory management",
            "vuln_type": "cow_race_unauthorized_write",
            "code_facts": ["mutex guarded transition"],
            "expected_decision_ids": [],
            "expect_deprioritize": True,
        }
    ]
    obs_path = tmp_path / "observations.jsonl"
    write_jsonl(obs_path, observations)

    report = evaluate_offline_broker_mutation(
        observations_path=obs_path,
        decision_point_paths=[dp_path],
        output_root=tmp_path / "output",
    )

    item = report["per_observation"][0]
    assert item["strong_ids"] == []
    assert item["high_conf_ids"] == []
    assert item["suppressed"] is True
    assert item["has_safety_warning"] is True
    assert report["metrics"]["protected_negative_suppression_rate"] == 1.0
    assert report["metrics"]["high_confidence_wrong_rate"] == 0.0
    assert "mut-prot-cow-syn" not in report["failure_attribution"]["protected_not_suppressed"]
