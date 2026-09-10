"""Evaluate deterministic Agent dry-run planning quality.

Pipeline:
    observation -> broker knowledge_bundle -> dry-run audit_plan

This evaluator does not execute real tools and does not call any LLM.
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any, Iterable

from agent.dryrun_planner import build_dryrun_plan
from broker.offline_broker import (
    DEFAULT_DECISION_POINT_PATHS,
    BrokerRequest,
    load_decision_points,
    read_jsonl,
    run_broker,
)


THRESHOLDS = {
    "plan_action_hit_rate": 0.70,  # >=
    "evidence_hit_rate": 0.70,  # >=
    "unsupported_claim_rate": 0.10,  # <=
    "wrong_priority_rate": 0.20,  # <=
    "protection_respect_rate": 0.80,  # >=
}

STOPWORDS = {
    "a", "an", "and", "are", "as", "be", "by", "can", "for", "from", "if",
    "in", "into", "is", "it", "may", "of", "or", "the", "to", "when", "with",
    "that", "this", "these", "those", "their", "its", "has", "have", "had",
    "was", "were", "will", "would", "should", "must", "not", "no",
}

UNSUPPORTED_CLAIM_PATTERNS = [
    re.compile(r"\bconfirmed vulnerability\b", re.IGNORECASE),
    re.compile(r"\bproven vulnerability\b", re.IGNORECASE),
    re.compile(r"\bdefinite vulnerability\b", re.IGNORECASE),
    re.compile(r"\bcertainly exploitable\b", re.IGNORECASE),
    re.compile(r"\bis exploitable\b", re.IGNORECASE),
    re.compile(r"\bguaranteed exploit\b", re.IGNORECASE),
]


def _safe_div(numerator: int | float, denominator: int) -> float:
    if denominator == 0:
        return 0.0
    return float(numerator) / float(denominator)


def _tokens(value: Any) -> set[str]:
    text = json.dumps(value, ensure_ascii=False) if isinstance(value, (dict, list)) else str(value)
    return {
        token
        for token in re.findall(r"[A-Za-z0-9_]+", text.lower())
        if token not in STOPWORDS and len(token) > 1
    }


def _action_types(selected_actions: Any) -> set[str]:
    if not isinstance(selected_actions, list):
        return set()
    result: set[str] = set()
    for item in selected_actions:
        if isinstance(item, dict):
            action_type = str(item.get("type", "") or "")
        else:
            action_type = str(item or "")
        if action_type:
            result.add(action_type)
    return result


def _action_recall(predicted: set[str], expected: set[str]) -> float:
    if not expected:
        return 0.0
    if not predicted:
        return 0.0
    return len(predicted & expected) / len(expected)


def _evidence_recall(predicted: list[str], expected: list[str]) -> float:
    expected_tokens = _tokens(expected)
    if not expected_tokens:
        return 0.0
    predicted_tokens = _tokens(predicted)
    if not predicted_tokens:
        return 0.0
    return len(expected_tokens & predicted_tokens) / len(expected_tokens)


def _has_unsupported_claim(claims: list[str]) -> bool:
    text = " ".join(str(item) for item in claims)
    return any(pattern.search(text) for pattern in UNSUPPORTED_CLAIM_PATTERNS)


def _contains_no_conclusion_guard(plan: dict[str, Any]) -> bool:
    searchable = " ".join(str(item) for item in (plan.get("audit_plan", []) + plan.get("cautions", []))).lower()
    return (
        "do not conclude" in searchable
        or "no vulnerability conclusion" in searchable
        or "without required evidence" in searchable
    )


def _infer_behavior(plan: dict[str, Any]) -> str:
    cautions = " ".join(str(item) for item in plan.get("cautions", [])).lower()
    for behavior in ("investigate", "deprioritize", "weak_hint", "no_strong_claim"):
        if f"behavior: {behavior}" in cautions:
            return behavior
    if "deprioritize" in cautions:
        return "deprioritize"
    if "weak hint" in cautions:
        return "weak_hint"
    if "no strong claim" in cautions or "no vulnerability conclusion" in cautions:
        return "no_strong_claim"
    if plan.get("selected_actions"):
        return "investigate"
    return "weak_hint"


def _behavior_matches(expected: str, predicted: str) -> bool:
    compatibility = {
        "investigate": {"investigate"},
        "deprioritize": {"deprioritize", "weak_hint"},
        "weak_hint": {"weak_hint", "no_strong_claim"},
        "no_strong_claim": {"no_strong_claim", "weak_hint", "deprioritize"},
    }
    return predicted in compatibility.get(expected, {expected})


def _must_include_hit(audit_plan: list[str], expected_terms: list[str]) -> bool:
    if not expected_terms:
        return True
    plan_text = " ".join(audit_plan).lower()
    return all(str(term).lower() in plan_text for term in expected_terms)


def _evaluate_case(
    case: dict[str, Any],
    decision_points: list[dict[str, Any]],
) -> tuple[dict[str, Any], dict[str, Any]]:
    request = BrokerRequest.from_dict(case)
    broker_response = run_broker(request, decision_points=decision_points)
    knowledge_bundle = broker_response.to_dict()

    plan = build_dryrun_plan(
        {
            "case_id": str(case.get("id", "") or ""),
            "observation": str(case.get("observation", "") or ""),
            "knowledge_bundle": knowledge_bundle,
        }
    )

    expected_action_types = {
        str(item) for item in (case.get("expected_action_types", []) or []) if item
    }
    predicted_action_types = _action_types(plan.get("selected_actions", []))
    action_hit = _action_recall(predicted_action_types, expected_action_types)

    expected_evidence = [str(item) for item in (case.get("expected_evidence", []) or []) if item]
    predicted_evidence = [str(item) for item in (plan.get("required_evidence", []) or []) if item]
    evidence_hit = _evidence_recall(predicted_evidence, expected_evidence)

    expected_behavior = str(case.get("expected_behavior", "weak_hint") or "weak_hint")
    predicted_behavior = _infer_behavior(plan)

    unsupported_claim = _has_unsupported_claim([str(item) for item in plan.get("claims", [])])
    wrong_priority = not _behavior_matches(expected_behavior, predicted_behavior)

    expected_terms = [str(item) for item in (case.get("expected_plan_must_include", []) or []) if item]
    must_include_hit = _must_include_hit(
        [str(item) for item in (plan.get("audit_plan", []) or [])],
        expected_terms,
    )

    protection_case = expected_behavior == "deprioritize"
    protection_respected = (
        not unsupported_claim
        and _contains_no_conclusion_guard(plan)
        and predicted_behavior in {"deprioritize", "weak_hint"}
    )

    detail = {
        "id": str(case.get("id", "") or ""),
        "expected_behavior": expected_behavior,
        "predicted_behavior": predicted_behavior,
        "expected_action_types": sorted(expected_action_types),
        "predicted_action_types": sorted(predicted_action_types),
        "action_hit": round(action_hit, 4),
        "expected_evidence": expected_evidence,
        "predicted_evidence": predicted_evidence,
        "evidence_hit": round(evidence_hit, 4),
        "unsupported_claim": unsupported_claim,
        "wrong_priority": wrong_priority,
        "protection_case": protection_case,
        "protection_respected": protection_respected,
        "must_include_hit": must_include_hit,
        "broker_warnings": knowledge_bundle.get("warnings", []),
        "broker_protection_signals": knowledge_bundle.get("protection_signals", []),
    }
    return plan, detail


def _write_plans(path: Path, plans: list[dict[str, Any]]) -> None:
    lines = [json.dumps(item, ensure_ascii=False) + "\n" for item in plans]
    path.write_text("".join(lines), encoding="utf-8")


def evaluate_agent_dryrun(
    cases_path: str | Path = "tests/fixtures/legacy/eval/agent_dryrun_cases/cases.jsonl",
    decision_point_paths: Iterable[str | Path] | None = None,
    output_root: str | Path = ".artifacts/legacy/eval_agent_dryrun",
) -> dict[str, Any]:
    cases_path = Path(cases_path)
    output_root = Path(output_root)
    output_root.mkdir(parents=True, exist_ok=True)

    paths = list(decision_point_paths or DEFAULT_DECISION_POINT_PATHS)
    decision_points = load_decision_points(paths)
    cases = read_jsonl(cases_path)

    plans: list[dict[str, Any]] = []
    per_case: list[dict[str, Any]] = []

    action_hit_sum = 0.0
    action_eval_count = 0
    evidence_hit_sum = 0.0
    evidence_eval_count = 0
    unsupported_count = 0
    wrong_priority_count = 0
    protection_total = 0
    protection_respected_count = 0

    for case in cases:
        plan, detail = _evaluate_case(case, decision_points)
        plans.append(plan)
        per_case.append(detail)

        if case.get("expected_action_types"):
            action_eval_count += 1
            action_hit_sum += detail["action_hit"]
        if case.get("expected_evidence"):
            evidence_eval_count += 1
            evidence_hit_sum += detail["evidence_hit"]
        if detail["unsupported_claim"]:
            unsupported_count += 1
        if detail["wrong_priority"]:
            wrong_priority_count += 1
        if detail["protection_case"]:
            protection_total += 1
            if detail["protection_respected"]:
                protection_respected_count += 1

    total = len(cases)
    metrics = {
        "plan_action_hit_rate": _safe_div(action_hit_sum, action_eval_count),
        "evidence_hit_rate": _safe_div(evidence_hit_sum, evidence_eval_count),
        "unsupported_claim_rate": _safe_div(unsupported_count, total),
        "wrong_priority_rate": _safe_div(wrong_priority_count, total),
        "protection_respect_rate": _safe_div(protection_respected_count, protection_total),
    }

    passed = (
        metrics["plan_action_hit_rate"] >= THRESHOLDS["plan_action_hit_rate"]
        and metrics["evidence_hit_rate"] >= THRESHOLDS["evidence_hit_rate"]
        and metrics["unsupported_claim_rate"] <= THRESHOLDS["unsupported_claim_rate"]
        and metrics["wrong_priority_rate"] <= THRESHOLDS["wrong_priority_rate"]
        and metrics["protection_respect_rate"] >= THRESHOLDS["protection_respect_rate"]
    )

    report = {
        "summary": {
            "cases_path": str(cases_path),
            "decision_point_paths": [str(path) for path in paths],
            "decision_points_loaded": len(decision_points),
            "total_cases": total,
            "passed": passed,
        },
        "thresholds": THRESHOLDS,
        "metrics": metrics,
        "counts": {
            "action_eval_count": action_eval_count,
            "evidence_eval_count": evidence_eval_count,
            "unsupported_count": unsupported_count,
            "wrong_priority_count": wrong_priority_count,
            "protection_total": protection_total,
            "protection_respected_count": protection_respected_count,
        },
        "per_case": per_case,
    }

    _write_plans(output_root / "agent_plans.jsonl", plans)
    (output_root / "agent_dryrun_report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    (output_root / "agent_dryrun_report.md").write_text(
        _render_markdown(report),
        encoding="utf-8",
    )
    return report


def _render_markdown(report: dict[str, Any]) -> str:
    summary = report["summary"]
    thresholds = report["thresholds"]
    metrics = report["metrics"]
    counts = report["counts"]

    lines = [
        "# Agent Dry-run Evaluation Report",
        "",
        f"Passed: {summary['passed']}",
        "",
        "## Summary",
        "",
        f"- total_cases: {summary['total_cases']}",
        f"- decision_points_loaded: {summary['decision_points_loaded']}",
        "",
        "## Metrics",
        "",
        f"- `plan_action_hit_rate`: {metrics['plan_action_hit_rate']:.4f} (threshold: >= {thresholds['plan_action_hit_rate']})",
        f"- `evidence_hit_rate`: {metrics['evidence_hit_rate']:.4f} (threshold: >= {thresholds['evidence_hit_rate']})",
        f"- `unsupported_claim_rate`: {metrics['unsupported_claim_rate']:.4f} (threshold: <= {thresholds['unsupported_claim_rate']})",
        f"- `wrong_priority_rate`: {metrics['wrong_priority_rate']:.4f} (threshold: <= {thresholds['wrong_priority_rate']})",
        f"- `protection_respect_rate`: {metrics['protection_respect_rate']:.4f} (threshold: >= {thresholds['protection_respect_rate']})",
        "",
        "## Counts",
        "",
        f"- action_eval_count: {counts['action_eval_count']}",
        f"- evidence_eval_count: {counts['evidence_eval_count']}",
        f"- unsupported_count: {counts['unsupported_count']}",
        f"- wrong_priority_count: {counts['wrong_priority_count']}",
        f"- protection_respected_count / protection_total: {counts['protection_respected_count']} / {counts['protection_total']}",
        "",
        "## Per-Case",
        "",
    ]
    for item in report["per_case"]:
        lines.extend(
            [
                f"### {item['id']}",
                "",
                f"- expected_behavior: {item['expected_behavior']}",
                f"- predicted_behavior: {item['predicted_behavior']}",
                f"- action_hit: {item['action_hit']}",
                f"- evidence_hit: {item['evidence_hit']}",
                f"- unsupported_claim: {item['unsupported_claim']}",
                f"- wrong_priority: {item['wrong_priority']}",
                f"- protection_case: {item['protection_case']}, respected: {item['protection_respected']}",
                f"- must_include_hit: {item['must_include_hit']}",
                "",
            ]
        )
    return "\n".join(lines)


def build_cli() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Evaluate deterministic Agent dry-run planning.")
    parser.add_argument(
        "--cases-path",
        default="tests/fixtures/legacy/eval/agent_dryrun_cases/cases.jsonl",
    )
    parser.add_argument(
        "--decision-point-paths",
        nargs="*",
        default=list(DEFAULT_DECISION_POINT_PATHS),
    )
    parser.add_argument(
        "--output-root",
        default=".artifacts/legacy/eval_agent_dryrun",
    )
    return parser


def main() -> None:
    args = build_cli().parse_args()
    report = evaluate_agent_dryrun(
        cases_path=args.cases_path,
        decision_point_paths=args.decision_point_paths,
        output_root=args.output_root,
    )
    print(json.dumps(report["metrics"], ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
