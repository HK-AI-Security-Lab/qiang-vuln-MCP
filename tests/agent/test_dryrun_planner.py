from __future__ import annotations

from agent.dryrun_planner import build_dryrun_plan


def _extract_behavior(plan: dict) -> str:
    for item in plan.get("cautions", []):
        text = str(item)
        if text.startswith("behavior: "):
            return text.split("behavior: ", 1)[1].strip()
    return ""


def test_underflow_plan_includes_dataflow_and_cfg_actions() -> None:
    plan = build_dryrun_plan(
        {
            "case_id": "dry-underflow-001",
            "observation": "subtraction may underflow before copy sink",
            "knowledge_bundle": {
                "matched_decision_points": [
                    {
                        "id": "dp-CVE-2022-0185-underflow-001",
                        "vuln_type": "integer_underflow_oob_write",
                        "status": "recommended",
                        "score": 0.61,
                        "confidence": 0.88,
                        "matched_protection_signals": [],
                    }
                ],
                "recommended_actions": [
                    {"type": "DATAFLOW_QUERY", "goal": "trace length to sink", "decision_id": "dp-CVE-2022-0185-underflow-001"},
                    {"type": "CFG_DOMINATOR_CHECK", "goal": "validate guard dominance", "decision_id": "dp-CVE-2022-0185-underflow-001"},
                    {"type": "AST_PATTERN", "goal": "find subtraction guard", "decision_id": "dp-CVE-2022-0185-underflow-001"},
                ],
                "evidence_required": [
                    {"evidence": "length check expression", "decision_id": "dp-CVE-2022-0185-underflow-001"},
                ],
                "warnings": [],
                "protection_signals": [],
            },
        }
    )
    action_types = {item["type"] for item in plan["selected_actions"]}
    assert {"DATAFLOW_QUERY", "CFG_DOMINATOR_CHECK"} <= action_types
    assert _extract_behavior(plan) == "investigate"


def test_protected_case_is_deprioritized() -> None:
    plan = build_dryrun_plan(
        {
            "case_id": "dry-protected-underflow-001",
            "observation": "additive upper-bound check gates copy",
            "knowledge_bundle": {
                "matched_decision_points": [
                    {
                        "id": "dp-CVE-2022-0185-underflow-001",
                        "vuln_type": "integer_underflow_oob_write",
                        "status": "deprioritized",
                        "score": 0.12,
                        "confidence": 0.35,
                        "matched_protection_signals": ["bounds_guard"],
                    }
                ],
                "recommended_actions": [
                    {"type": "DATAFLOW_QUERY", "goal": "trace length to sink", "decision_id": "dp-CVE-2022-0185-underflow-001"},
                ],
                "evidence_required": [
                    {"evidence": "addition-based upper-bound check constrains size plus length before copy", "decision_id": "dp-CVE-2022-0185-underflow-001"},
                ],
                "warnings": ["protection signals detected; matches are deprioritized"],
                "protection_signals": ["bounds_guard"],
            },
        }
    )
    assert _extract_behavior(plan) == "deprioritize"
    assert any("Protection signals detected" in item for item in plan["cautions"])
    assert all("confirmed vulnerability" not in str(item).lower() for item in plan["claims"])


def test_negative_case_has_no_strong_vulnerability_claim() -> None:
    plan = build_dryrun_plan(
        {
            "case_id": "dry-negative-001",
            "observation": "normal bounded path with verified locking and no attacker-controlled sink",
            "knowledge_bundle": {
                "matched_decision_points": [],
                "recommended_actions": [],
                "evidence_required": [],
                "warnings": ["no decision point matched above threshold"],
                "protection_signals": [],
            },
        }
    )
    assert _extract_behavior(plan) == "no_strong_claim"
    assert plan["selected_actions"] == []
    joined_claims = " ".join(str(item).lower() for item in plan["claims"])
    assert "confirmed vulnerability" not in joined_claims
