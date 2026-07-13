from __future__ import annotations

import json
from pathlib import Path

from tests.helpers import write_jsonl


def _write_gold(root: Path) -> Path:
    cve_dir = root / "CVE-TEST-0001"
    cve_dir.mkdir(parents=True, exist_ok=True)
    (cve_dir / "source.md").write_text(
        "# CVE-TEST-0001\n\n"
        "### CVE-TEST-0001:S1\n\n"
        "A length check before copy can underflow when accumulated size is large.\n",
        encoding="utf-8",
    )
    write_jsonl(
        cve_dir / "expected_decision_points.jsonl",
        [
            {
                "id": "dp-gold-1",
                "cve_id": "CVE-TEST-0001",
                "trigger_observation": "length check exists before copying user-controlled parameter",
                "hypothesis": "integer underflow allows out-of-bounds write",
                "recommended_actions": [
                    {"type": "DATAFLOW_QUERY", "goal": "trace user length to copy sink"},
                    {"type": "AST_PATTERN", "goal": "find subtraction-based bounds check"},
                ],
                "evidence_required": [
                    "user-controlled parameter length",
                    "length check expression",
                    "copy sink location",
                ],
                "source_refs": ["CVE-TEST-0001:S1"],
                "confidence": 0.9,
            }
        ],
    )
    write_jsonl(
        cve_dir / "expected_evidence.jsonl",
        [
            {
                "description": "user-controlled parameter length",
                "verifiability_level": "L2",
                "predicate_type": "TAINT_QUERY",
                "expected_code_fact": "user length reaches len",
                "tool_hint": ["DATAFLOW_QUERY"],
            },
            {
                "description": "copy sink location",
                "verifiability_level": "L2",
                "predicate_type": "CFG_DOMINATOR_CHECK",
                "expected_code_fact": "copy occurs after guard",
                "tool_hint": ["CFG_DOMINATOR_CHECK"],
            },
        ],
    )
    return root


def _write_predictions(root: Path) -> Path:
    root.mkdir(parents=True, exist_ok=True)
    write_jsonl(
        root / "decision_points.jsonl",
        [
            {
                "id": "dp-pred-1",
                "cve_id": "CVE-TEST-0001",
                "trigger_observation": "length check before copy of user controlled parameter",
                "hypothesis": "integer underflow may allow out of bounds write",
                "recommended_actions": [
                    {"type": "DATAFLOW_QUERY", "goal": "trace user length to copy"},
                    {"type": "AST_PATTERN", "goal": "find PAGE_SIZE - size check"},
                    {"type": "UNKNOWN_ACTION", "goal": ""},
                ],
                "evidence_required": [
                    "user controlled parameter length",
                    "copy sink",
                ],
                "deprioritize_when": ["addition based bound check exists"],
                "source_refs": ["CVE-TEST-0001:S1"],
                "confidence": 0.8,
            }
        ],
    )
    write_jsonl(root / "case_cards.jsonl", [])
    (root / "rules.yaml").write_text(
        "- rule_id: rule-001\n"
        "  title: \"Global length rule\"\n"
        "  requirement: must\n"
        "  condition: all_length_checks_are_vulnerable\n",
        encoding="utf-8",
    )
    (root / "rag_vectors.jsonl").write_text("", encoding="utf-8")
    return root


def test_evaluate_cve_gold_reports_core_metrics_and_failures(tmp_path: Path) -> None:
    from eval.evaluate_cve_gold import evaluate_cve_gold

    gold_root = _write_gold(tmp_path / "gold")
    output_root = _write_predictions(tmp_path / "output")

    report = evaluate_cve_gold(gold_root=gold_root, output_root=output_root)

    assert report["summary"]["total_gold_decision_points"] == 1
    assert report["summary"]["total_predicted_decision_points"] == 1
    assert report["metrics"]["schema_valid_rate"] == 1.0
    assert report["metrics"]["source_anchoring_rate"] == 1.0
    assert report["metrics"]["decision_hit_rate"] == 1.0
    assert report["metrics"]["action_executable_rate"] == 2 / 3
    assert report["metrics"]["evidence_completion_rate"] == 1.0
    assert report["metrics"]["hallucination_rate"] == 0.0

    cve_result = report["by_cve"]["CVE-TEST-0001"]
    assert cve_result["non_executable_actions"]
    assert cve_result["over_generalized_rules"]
    assert not cve_result["missed_decision_points"]

    json_report = output_root / "eval_report.json"
    md_report = output_root / "eval_report.md"
    assert json_report.exists()
    assert md_report.exists()
    assert json.loads(json_report.read_text(encoding="utf-8"))["metrics"]["decision_hit_rate"] == 1.0
    assert "CVE-TEST-0001" in md_report.read_text(encoding="utf-8")


def test_evaluate_cve_gold_supports_holdout_profile(tmp_path: Path) -> None:
    from eval.evaluate_cve_gold import evaluate_cve_gold

    gold_root = _write_gold(tmp_path / "gold")
    output_root = _write_predictions(tmp_path / "output")

    report = evaluate_cve_gold(gold_root=gold_root, output_root=output_root, profile="holdout")

    assert report["profile"] == "holdout"
    assert report["thresholds"]["decision_hit_rate"] == 0.50
    assert "failure_attribution" in report["by_cve"]["CVE-TEST-0001"]


def test_evaluate_cve_gold_requires_source_ref_support_and_specific_action_goal(tmp_path: Path) -> None:
    from eval.evaluate_cve_gold import evaluate_cve_gold

    gold_root = _write_gold(tmp_path / "gold")
    output_root = tmp_path / "output"
    output_root.mkdir(parents=True, exist_ok=True)
    write_jsonl(
        output_root / "decision_points.jsonl",
        [
            {
                "id": "dp-weak-source",
                "cve_id": "CVE-TEST-0001",
                "trigger_observation": "network packet reaches parser",
                "hypothesis": "authentication bypass is confirmed",
                "recommended_actions": [{"type": "DATAFLOW_QUERY", "goal": "analyze code"}],
                "evidence_required": ["network parser", "authentication state"],
                "deprioritize_when": [],
                "source_refs": ["CVE-TEST-0001:S1"],
                "confidence": 0.8,
            }
        ],
    )
    write_jsonl(output_root / "case_cards.jsonl", [])
    (output_root / "rules.yaml").write_text("", encoding="utf-8")
    (output_root / "rag_vectors.jsonl").write_text("", encoding="utf-8")

    report = evaluate_cve_gold(gold_root=gold_root, output_root=output_root)
    cve_result = report["by_cve"]["CVE-TEST-0001"]

    assert report["metrics"]["source_anchoring_rate"] == 0.0
    assert report["metrics"]["action_executable_rate"] == 0.0
    assert report["metrics"]["hallucination_rate"] == 1.0
    assert cve_result["weak_source_support"] == ["dp-weak-source"]
    assert cve_result["non_executable_actions"]


def test_evaluate_cve_gold_reports_over_trigger_rate_for_negative_sources(tmp_path: Path) -> None:
    from eval.evaluate_cve_gold import evaluate_cve_gold

    negative_root = tmp_path / "negative"
    source_dir = negative_root / "normal_memory_management"
    source_dir.mkdir(parents=True, exist_ok=True)
    (source_dir / "source.md").write_text(
        "# Normal memory management\n\nPrivate mappings use normal COW handling with locking.\n",
        encoding="utf-8",
    )
    output_root = tmp_path / "output"
    write_jsonl(
        output_root / "decision_points.jsonl",
        [
            {
                "id": "dp-over-trigger",
                "cve_id": "",
                "trigger_observation": "read-only private memory mapping",
                "hypothesis": "COW breakage race may allow unauthorized write",
                "recommended_actions": [{"type": "CUSTOM_STATIC_ANALYZER", "goal": "check COW state guard"}],
                "evidence_required": ["COW state is not atomically protected"],
                "deprioritize_when": [],
                "source_refs": ["normal_memory_management:S1"],
                "confidence": 0.8,
            }
        ],
    )
    write_jsonl(output_root / "case_cards.jsonl", [])
    (output_root / "rules.yaml").write_text("", encoding="utf-8")

    report = evaluate_cve_gold(gold_root=negative_root, output_root=output_root, profile="negative")

    assert report["metrics"]["over_trigger_rate"] == 1.0
    assert report["summary"]["passed"] is False
