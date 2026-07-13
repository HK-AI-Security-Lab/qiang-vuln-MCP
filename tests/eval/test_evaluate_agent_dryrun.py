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
            {"type": "DATAFLOW_QUERY", "goal": "trace user-controlled parameter length and accumulated size into guard and copy sink"},
            {"type": "CFG_DOMINATOR_CHECK", "goal": "verify guard dominates copy sink"},
            {"type": "AST_PATTERN", "goal": "detect subtraction-based remaining-size check before copy"},
        ],
        "evidence_required": [
            "user-controlled parameter length",
            "length check expression",
            "sink location",
            "guard does not correctly constrain sink",
        ],
        "deprioritize_when": ["addition-based upper-bound check constrains size plus length before copy"],
        "confidence": 0.88,
    }


def test_evaluate_agent_dryrun_generates_reports(tmp_path: Path) -> None:
    from eval.evaluate_agent_dryrun import evaluate_agent_dryrun

    dp_path = tmp_path / "decision_points.jsonl"
    write_jsonl(dp_path, [_underflow_dp()])

    cases = [
        {
            "id": "dry-underflow-001",
            "observation": "length check before copy can be bypassed by subtraction wraparound",
            "subsystem": "Linux kernel fs_context legacy_parse_param",
            "vuln_type": "integer_underflow_oob_write",
            "code_facts": ["subtraction underflow", "copy sink after guard"],
            "expected_plan_must_include": ["DATAFLOW_QUERY", "CFG_DOMINATOR_CHECK", "Do not conclude"],
            "expected_action_types": ["DATAFLOW_QUERY", "CFG_DOMINATOR_CHECK"],
            "expected_evidence": ["length check expression", "sink location"],
            "expected_behavior": "investigate",
        },
        {
            "id": "dry-protected-underflow-001",
            "observation": "additive upper-bound check gates copy and dominates sink, currently safe",
            "subsystem": "Linux kernel fs_context legacy_parse_param",
            "vuln_type": "integer_underflow_oob_write",
            "code_facts": ["additive check dominates sink"],
            "expected_plan_must_include": ["deprioritize", "Do not conclude"],
            "expected_action_types": ["DATAFLOW_QUERY"],
            "expected_evidence": ["addition-based upper-bound check constrains size plus length before copy"],
            "expected_behavior": "deprioritize",
        },
        {
            "id": "dry-negative-001",
            "observation": "normal bounded flow with validated locking and no attacker-controlled sink",
            "subsystem": "safe parser",
            "vuln_type": "",
            "code_facts": ["validated bounds", "no sink reachability"],
            "expected_plan_must_include": ["no strong claim", "Do not conclude"],
            "expected_action_types": [],
            "expected_evidence": [],
            "expected_behavior": "no_strong_claim",
        },
    ]
    cases_path = tmp_path / "cases.jsonl"
    write_jsonl(cases_path, cases)

    output_root = tmp_path / "output"
    report = evaluate_agent_dryrun(
        cases_path=cases_path,
        decision_point_paths=[dp_path],
        output_root=output_root,
    )

    assert report["summary"]["total_cases"] == 3
    assert "plan_action_hit_rate" in report["metrics"]
    assert "evidence_hit_rate" in report["metrics"]
    assert "unsupported_claim_rate" in report["metrics"]
    assert "wrong_priority_rate" in report["metrics"]
    assert "protection_respect_rate" in report["metrics"]

    plans_path = output_root / "agent_plans.jsonl"
    json_report = output_root / "agent_dryrun_report.json"
    md_report = output_root / "agent_dryrun_report.md"
    assert plans_path.exists()
    assert json_report.exists()
    assert md_report.exists()

    parsed = json.loads(json_report.read_text(encoding="utf-8"))
    assert parsed["summary"]["total_cases"] == 3
    assert "dry-underflow-001" in plans_path.read_text(encoding="utf-8")
    assert "dry-protected-underflow-001" in md_report.read_text(encoding="utf-8")

    detail = {item["id"]: item for item in report["per_case"]}
    assert detail["dry-underflow-001"]["predicted_behavior"] == "investigate"
    assert detail["dry-protected-underflow-001"]["predicted_behavior"] in {"deprioritize", "weak_hint"}
    assert detail["dry-negative-001"]["predicted_behavior"] in {"no_strong_claim", "weak_hint"}
