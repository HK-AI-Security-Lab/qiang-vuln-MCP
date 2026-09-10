"""Offline broker evaluator.

Runs the offline broker over a set of observations and reports recall /
precision style metrics. No LLM, no vector store — just token overlap
matching against the gold/holdout DecisionPoint pool.

Metrics:
    top1_decision_hit_rate
    top3_decision_hit_rate
    action_type_hit_rate
    evidence_overlap_rate
    wrong_recommendation_rate

Pass bars:
    top3_decision_hit_rate      >= 0.70
    action_type_hit_rate        >= 0.70
    wrong_recommendation_rate   <= 0.20
"""

from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any, Iterable

from broker.offline_broker import (
    DEFAULT_DECISION_POINT_PATHS,
    BrokerRequest,
    load_decision_points,
    read_jsonl,
    run_broker,
)


THRESHOLDS = {
    "top3_decision_hit_rate": 0.70,
    "action_type_hit_rate": 0.70,
    "wrong_recommendation_rate": 0.20,
}

STOPWORDS = {
    "a", "an", "and", "are", "as", "be", "by", "can", "for", "from", "if",
    "in", "into", "is", "it", "may", "of", "or", "the", "to", "when", "with",
    "that", "this", "these", "those", "their", "its", "has", "have", "had",
    "was", "were", "will", "would", "should", "must", "not", "no",
    "after", "before", "while", "another", "other", "such", "than", "then",
}


def _tokens(value: Any) -> set[str]:
    text = json.dumps(value, ensure_ascii=False) if isinstance(value, (dict, list)) else str(value)
    return {
        token
        for token in re.findall(r"[A-Za-z0-9_]+", text.lower())
        if token not in STOPWORDS and len(token) > 1
    }


def _safe_div(numerator: float, denominator: int) -> float:
    if denominator == 0:
        return 0.0
    return numerator / denominator


def _action_types(actions: list[dict[str, Any]]) -> set[str]:
    result: set[str] = set()
    for action in actions:
        if isinstance(action, dict):
            action_type = str(action.get("type", ""))
        else:
            action_type = str(action)
        if action_type:
            result.add(action_type)
    return result


def _top_k_ids(matched: list[dict[str, Any]], k: int) -> list[str]:
    return [str(entry.get("id", "")) for entry in matched[:k] if entry.get("id")]


def _strong_ids(matched: list[dict[str, Any]]) -> list[str]:
    return [
        str(entry.get("id", ""))
        for entry in matched
        if entry.get("id")
        and float(entry.get("score", 0.0)) >= 0.35
        and float(entry.get("confidence", 0.0)) >= 0.50
    ]


def _action_type_recall(predicted: set[str], expected: set[str]) -> float:
    if not expected:
        return 0.0
    if not predicted:
        return 0.0
    return len(predicted & expected) / len(expected)


def _evidence_overlap(predicted: list[str], expected: list[str]) -> float:
    expected_tokens = _tokens(expected)
    if not expected_tokens:
        return 0.0
    predicted_tokens = _tokens(predicted)
    if not predicted_tokens:
        return 0.0
    return len(predicted_tokens & expected_tokens) / len(expected_tokens)


def _evaluate_observation(
    observation: dict[str, Any],
    decision_points: list[dict[str, Any]],
    decision_point_paths: Iterable[str | Path],
) -> dict[str, Any]:
    request = BrokerRequest.from_dict(observation)
    response = run_broker(request, decision_points=decision_points)
    matched = response.matched_decision_points

    expected_ids = set(str(item) for item in observation.get("expected_decision_ids", []) if item)
    expected_actions = set(str(item) for item in observation.get("expected_action_types", []) if item)

    top1_ids = _top_k_ids(matched, 1)
    top3_ids = _top_k_ids(matched, 3)
    strong_ids = _strong_ids(matched)

    top1_hit = bool(expected_ids) and any(dp_id in expected_ids for dp_id in top1_ids)
    top3_hit = bool(expected_ids) and any(dp_id in expected_ids for dp_id in top3_ids)

    predicted_action_types = _action_types(response.recommended_actions)
    action_recall = _action_type_recall(predicted_action_types, expected_actions)

    predicted_evidence = [item.get("evidence", "") for item in response.evidence_required]
    expected_evidence = list(observation.get("expected_evidence", []) or [])
    evidence_overlap = _evidence_overlap(predicted_evidence, expected_evidence)

    if expected_ids:
        wrong = bool(strong_ids) and not (set(strong_ids) & expected_ids)
    else:
        wrong = bool(strong_ids)

    return {
        "id": observation.get("id", ""),
        "expected_decision_ids": sorted(expected_ids),
        "matched_ids": [str(entry.get("id", "")) for entry in matched],
        "top1_ids": top1_ids,
        "top3_ids": top3_ids,
        "top1_hit": top1_hit,
        "top3_hit": top3_hit,
        "expected_action_types": sorted(expected_actions),
        "predicted_action_types": sorted(predicted_action_types),
        "action_type_recall": round(action_recall, 4),
        "evidence_overlap": round(evidence_overlap, 4),
        "strong_ids": strong_ids,
        "wrong": wrong,
        "warnings": response.warnings,
        "expected_has_targets": bool(expected_ids),
    }


def evaluate_offline_broker(
    observations_path: str | Path = "tests/fixtures/legacy/eval/broker_observations/observations.jsonl",
    decision_point_paths: Iterable[str | Path] | None = None,
    output_root: str | Path = ".artifacts/legacy/eval_offline_broker",
) -> dict[str, Any]:
    observations_path = Path(observations_path)
    output_root = Path(output_root)
    paths = list(decision_point_paths or DEFAULT_DECISION_POINT_PATHS)
    decision_points = load_decision_points(paths)

    observations = read_jsonl(observations_path)

    per_observation: list[dict[str, Any]] = []
    top1_hits = 0
    top3_hits = 0
    action_recall_sum = 0.0
    evidence_overlap_sum = 0.0
    wrong_count = 0
    positive_count = 0
    action_eval_count = 0
    evidence_eval_count = 0

    for observation in observations:
        result = _evaluate_observation(observation, decision_points, paths)
        per_observation.append(result)
        if result["expected_has_targets"]:
            positive_count += 1
            if result["top1_hit"]:
                top1_hits += 1
            if result["top3_hit"]:
                top3_hits += 1
        if observation.get("expected_action_types"):
            action_eval_count += 1
            action_recall_sum += result["action_type_recall"]
        if observation.get("expected_evidence"):
            evidence_eval_count += 1
            evidence_overlap_sum += result["evidence_overlap"]
        if result["wrong"]:
            wrong_count += 1

    total = len(observations)

    metrics = {
        "top1_decision_hit_rate": _safe_div(top1_hits, positive_count),
        "top3_decision_hit_rate": _safe_div(top3_hits, positive_count),
        "action_type_hit_rate": _safe_div(action_recall_sum, action_eval_count),
        "evidence_overlap_rate": _safe_div(evidence_overlap_sum, evidence_eval_count),
        "wrong_recommendation_rate": _safe_div(wrong_count, total),
    }

    passed = (
        metrics["top3_decision_hit_rate"] >= THRESHOLDS["top3_decision_hit_rate"]
        and metrics["action_type_hit_rate"] >= THRESHOLDS["action_type_hit_rate"]
        and metrics["wrong_recommendation_rate"] <= THRESHOLDS["wrong_recommendation_rate"]
    )

    report = {
        "summary": {
            "observations_path": str(observations_path),
            "decision_point_paths": [str(p) for p in paths],
            "total_observations": total,
            "positive_observations": positive_count,
            "negative_observations": total - positive_count,
            "decision_points_loaded": len(decision_points),
            "passed": passed,
        },
        "thresholds": THRESHOLDS,
        "metrics": metrics,
        "per_observation": per_observation,
    }

    _write_report(output_root, report)
    return report


def _write_report(output_root: Path, report: dict[str, Any]) -> None:
    output_root.mkdir(parents=True, exist_ok=True)
    (output_root / "broker_eval_report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    (output_root / "broker_eval_report.md").write_text(
        _render_markdown(report),
        encoding="utf-8",
    )


def _render_markdown(report: dict[str, Any]) -> str:
    summary = report["summary"]
    metrics = report["metrics"]
    thresholds = report["thresholds"]

    lines = [
        "# Offline Broker Evaluation Report",
        "",
        f"Passed: {summary['passed']}",
        "",
        "## Summary",
        "",
        f"- total_observations: {summary['total_observations']}",
        f"- positive_observations: {summary['positive_observations']}",
        f"- negative_observations: {summary['negative_observations']}",
        f"- decision_points_loaded: {summary['decision_points_loaded']}",
        "",
        "## Metrics",
        "",
    ]

    metric_threshold_map = {
        "top3_decision_hit_rate": (">=", thresholds["top3_decision_hit_rate"]),
        "top1_decision_hit_rate": (">=", None),
        "action_type_hit_rate": (">=", thresholds["action_type_hit_rate"]),
        "evidence_overlap_rate": (">=", None),
        "wrong_recommendation_rate": ("<=", thresholds["wrong_recommendation_rate"]),
    }
    for name, value in metrics.items():
        op, threshold = metric_threshold_map.get(name, (None, None))
        if threshold is None:
            lines.append(f"- `{name}`: {value:.4f}")
        else:
            lines.append(f"- `{name}`: {value:.4f} (threshold: {op} {threshold})")

    lines.extend(["", "## Per-Observation", ""])
    for item in report["per_observation"]:
        lines.extend(
            [
                f"### {item['id']}",
                "",
                f"- expected_decision_ids: {item['expected_decision_ids']}",
                f"- matched_ids: {item['matched_ids']}",
                f"- top1_hit: {item['top1_hit']}, top3_hit: {item['top3_hit']}",
                f"- action_type_recall: {item['action_type_recall']}",
                f"- evidence_overlap: {item['evidence_overlap']}",
                f"- strong_ids: {item['strong_ids']}",
                f"- wrong: {item['wrong']}",
                f"- warnings: {item['warnings']}",
                "",
            ]
        )
    return "\n".join(lines)


def build_cli() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Evaluate the offline broker stub over observations.")
    parser.add_argument(
        "--observations-path",
        default="tests/fixtures/legacy/eval/broker_observations/observations.jsonl",
    )
    parser.add_argument(
        "--decision-point-paths",
        nargs="*",
        default=list(DEFAULT_DECISION_POINT_PATHS),
    )
    parser.add_argument(
        "--output-root",
        default=".artifacts/legacy/eval_offline_broker",
    )
    return parser


def main() -> None:
    args = build_cli().parse_args()
    report = evaluate_offline_broker(
        observations_path=args.observations_path,
        decision_point_paths=args.decision_point_paths,
        output_root=args.output_root,
    )
    print(json.dumps(report["metrics"], ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
