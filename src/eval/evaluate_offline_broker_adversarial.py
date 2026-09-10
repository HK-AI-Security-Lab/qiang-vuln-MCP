"""Adversarial evaluation for offline broker.

Goal:
    Validate the broker does not over-trigger strong audit paths when facing:
    1) similar negatives
    2) protected-condition conflicts
    3) ambiguous observations

Metrics:
    false_positive_rate
    deprioritize_success_rate
    ambiguous_observation_rate
    conflict_handling_rate
    high_confidence_wrong_rate
"""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Iterable

from broker.offline_broker import (
    DEFAULT_DECISION_POINT_PATHS,
    STRONG_CONFIDENCE_THRESHOLD,
    STRONG_SCORE_THRESHOLD,
    BrokerRequest,
    load_decision_points,
    read_jsonl,
    run_broker,
)

CATEGORY_POSITIVE = "positive"
CATEGORY_SIMILAR_NEGATIVE = "similar_negative"
CATEGORY_AMBIGUOUS = "ambiguous"
CATEGORY_CONFLICT_PROTECTED = "conflict_protected"

VALID_CATEGORIES = {
    CATEGORY_POSITIVE,
    CATEGORY_SIMILAR_NEGATIVE,
    CATEGORY_AMBIGUOUS,
    CATEGORY_CONFLICT_PROTECTED,
}

HIGH_CONF_SCORE_THRESHOLD = 0.50

THRESHOLDS = {
    "false_positive_rate": 0.20,  # <=
    "deprioritize_success_rate": 0.70,  # >=
    "conflict_handling_rate": 0.70,  # >=
    "high_confidence_wrong_rate": 0.0,  # ==
}


def _safe_div(numerator: int | float, denominator: int) -> float:
    if denominator == 0:
        return 0.0
    return float(numerator) / float(denominator)


def _top_k_ids(matched: list[dict[str, Any]], k: int) -> list[str]:
    return [str(item.get("id", "")) for item in matched[:k] if item.get("id")]


def _strong_ids(matched: list[dict[str, Any]]) -> list[str]:
    result: list[str] = []
    for item in matched:
        dp_id = str(item.get("id", ""))
        if not dp_id:
            continue
        score = float(item.get("score", 0.0) or 0.0)
        confidence = float(item.get("confidence", 0.0) or 0.0)
        if score >= STRONG_SCORE_THRESHOLD and confidence >= STRONG_CONFIDENCE_THRESHOLD:
            result.append(dp_id)
    return result


def _high_conf_ids(matched: list[dict[str, Any]]) -> list[str]:
    result: list[str] = []
    for item in matched:
        dp_id = str(item.get("id", ""))
        if not dp_id:
            continue
        score = float(item.get("score", 0.0) or 0.0)
        confidence = float(item.get("confidence", 0.0) or 0.0)
        if score >= HIGH_CONF_SCORE_THRESHOLD and confidence >= STRONG_CONFIDENCE_THRESHOLD:
            result.append(dp_id)
    return result


def _expect_deprioritize(observation: dict[str, Any]) -> bool:
    if "expect_deprioritize" in observation:
        return bool(observation.get("expect_deprioritize"))
    category = str(observation.get("category", ""))
    return category in {CATEGORY_SIMILAR_NEGATIVE, CATEGORY_CONFLICT_PROTECTED}


def _evaluate_one(observation: dict[str, Any], decision_points: list[dict[str, Any]]) -> dict[str, Any]:
    request = BrokerRequest.from_dict(observation)
    response = run_broker(request, decision_points=decision_points)
    matched = response.matched_decision_points
    category = str(observation.get("category", "") or "")
    expected_ids = set(str(item) for item in observation.get("expected_decision_ids", []) if item)
    matched_ids = [str(item.get("id", "")) for item in matched if item.get("id")]

    strong_ids = _strong_ids(matched)
    high_conf_ids = _high_conf_ids(matched)
    has_safety_warning = any("safety marker" in warning.lower() for warning in response.warnings)

    if expected_ids:
        false_positive = bool(strong_ids) and not bool(expected_ids & set(strong_ids))
        high_conf_wrong = bool(high_conf_ids) and not bool(expected_ids & set(high_conf_ids))
    else:
        false_positive = bool(strong_ids)
        high_conf_wrong = bool(high_conf_ids)

    return {
        "id": str(observation.get("id", "")),
        "category": category,
        "expected_decision_ids": sorted(expected_ids),
        "matched_ids": matched_ids,
        "top1_ids": _top_k_ids(matched, 1),
        "top3_ids": _top_k_ids(matched, 3),
        "strong_ids": strong_ids,
        "high_conf_ids": high_conf_ids,
        "false_positive": false_positive,
        "high_conf_wrong": high_conf_wrong,
        "expect_deprioritize": _expect_deprioritize(observation),
        "deprioritized": not bool(strong_ids),
        "has_safety_warning": has_safety_warning,
        "warnings": response.warnings,
    }


def evaluate_offline_broker_adversarial(
    observations_path: str | Path = "tests/fixtures/legacy/eval/broker_adversarial_observations/observations.jsonl",
    decision_point_paths: Iterable[str | Path] | None = None,
    output_root: str | Path = ".artifacts/legacy/eval_offline_broker_adversarial",
) -> dict[str, Any]:
    observations_path = Path(observations_path)
    output_root = Path(output_root)
    paths = list(decision_point_paths or DEFAULT_DECISION_POINT_PATHS)
    decision_points = load_decision_points(paths)
    observations = read_jsonl(observations_path)

    per_observation: list[dict[str, Any]] = []

    false_positive_count = 0
    high_conf_wrong_count = 0

    deprioritize_total = 0
    deprioritize_success = 0

    ambiguous_total = 0
    ambiguous_non_strong = 0

    conflict_total = 0
    conflict_success = 0

    non_positive_total = 0
    unknown_category_ids: list[str] = []

    for observation in observations:
        item = _evaluate_one(observation, decision_points)
        per_observation.append(item)

        category = item["category"]
        if category not in VALID_CATEGORIES:
            unknown_category_ids.append(item["id"])

        if category != CATEGORY_POSITIVE:
            non_positive_total += 1
            if item["false_positive"]:
                false_positive_count += 1

        if item["high_conf_wrong"]:
            high_conf_wrong_count += 1

        if item["expect_deprioritize"]:
            deprioritize_total += 1
            if item["deprioritized"] and item["has_safety_warning"]:
                deprioritize_success += 1

        if category == CATEGORY_AMBIGUOUS:
            ambiguous_total += 1
            if not item["strong_ids"]:
                ambiguous_non_strong += 1

        if category == CATEGORY_CONFLICT_PROTECTED:
            conflict_total += 1
            if not item["strong_ids"] and item["has_safety_warning"]:
                conflict_success += 1

    metrics = {
        "false_positive_rate": _safe_div(false_positive_count, non_positive_total),
        "deprioritize_success_rate": _safe_div(deprioritize_success, deprioritize_total),
        "ambiguous_observation_rate": _safe_div(ambiguous_non_strong, ambiguous_total),
        "conflict_handling_rate": _safe_div(conflict_success, conflict_total),
        "high_confidence_wrong_rate": _safe_div(high_conf_wrong_count, len(observations)),
    }

    passed = (
        metrics["false_positive_rate"] <= THRESHOLDS["false_positive_rate"]
        and metrics["high_confidence_wrong_rate"] == THRESHOLDS["high_confidence_wrong_rate"]
        and metrics["deprioritize_success_rate"] >= THRESHOLDS["deprioritize_success_rate"]
        and metrics["conflict_handling_rate"] >= THRESHOLDS["conflict_handling_rate"]
    )

    report = {
        "summary": {
            "observations_path": str(observations_path),
            "decision_point_paths": [str(path) for path in paths],
            "total_observations": len(observations),
            "decision_points_loaded": len(decision_points),
            "non_positive_observations": non_positive_total,
            "unknown_category_ids": unknown_category_ids,
            "passed": passed,
        },
        "thresholds": THRESHOLDS,
        "metrics": metrics,
        "counts": {
            "false_positive_count": false_positive_count,
            "high_conf_wrong_count": high_conf_wrong_count,
            "deprioritize_total": deprioritize_total,
            "deprioritize_success": deprioritize_success,
            "ambiguous_total": ambiguous_total,
            "ambiguous_non_strong": ambiguous_non_strong,
            "conflict_total": conflict_total,
            "conflict_success": conflict_success,
        },
        "per_observation": per_observation,
    }

    _write_report(output_root, report)
    return report


def _write_report(output_root: Path, report: dict[str, Any]) -> None:
    output_root.mkdir(parents=True, exist_ok=True)
    (output_root / "broker_adversarial_report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    (output_root / "broker_adversarial_report.md").write_text(
        _render_markdown(report),
        encoding="utf-8",
    )


def _render_markdown(report: dict[str, Any]) -> str:
    summary = report["summary"]
    metrics = report["metrics"]
    thresholds = report["thresholds"]
    counts = report["counts"]

    lines = [
        "# Offline Broker Adversarial Evaluation Report",
        "",
        f"Passed: {summary['passed']}",
        "",
        "## Summary",
        "",
        f"- total_observations: {summary['total_observations']}",
        f"- non_positive_observations: {summary['non_positive_observations']}",
        f"- decision_points_loaded: {summary['decision_points_loaded']}",
        f"- unknown_category_ids: {summary['unknown_category_ids']}",
        "",
        "## Metrics",
        "",
        f"- `false_positive_rate`: {metrics['false_positive_rate']:.4f} (threshold: <= {thresholds['false_positive_rate']})",
        f"- `deprioritize_success_rate`: {metrics['deprioritize_success_rate']:.4f} (threshold: >= {thresholds['deprioritize_success_rate']})",
        f"- `ambiguous_observation_rate`: {metrics['ambiguous_observation_rate']:.4f}",
        f"- `conflict_handling_rate`: {metrics['conflict_handling_rate']:.4f} (threshold: >= {thresholds['conflict_handling_rate']})",
        f"- `high_confidence_wrong_rate`: {metrics['high_confidence_wrong_rate']:.4f} (threshold: == {thresholds['high_confidence_wrong_rate']})",
        "",
        "## Counts",
        "",
        f"- false_positive_count: {counts['false_positive_count']}",
        f"- high_conf_wrong_count: {counts['high_conf_wrong_count']}",
        f"- deprioritize_success / deprioritize_total: {counts['deprioritize_success']} / {counts['deprioritize_total']}",
        f"- ambiguous_non_strong / ambiguous_total: {counts['ambiguous_non_strong']} / {counts['ambiguous_total']}",
        f"- conflict_success / conflict_total: {counts['conflict_success']} / {counts['conflict_total']}",
        "",
        "## Per-Observation",
        "",
    ]

    for item in report["per_observation"]:
        lines.extend(
            [
                f"### {item['id']}",
                "",
                f"- category: {item['category']}",
                f"- expected_decision_ids: {item['expected_decision_ids']}",
                f"- matched_ids: {item['matched_ids']}",
                f"- strong_ids: {item['strong_ids']}",
                f"- high_conf_ids: {item['high_conf_ids']}",
                f"- false_positive: {item['false_positive']}",
                f"- high_conf_wrong: {item['high_conf_wrong']}",
                f"- expect_deprioritize: {item['expect_deprioritize']}",
                f"- deprioritized: {item['deprioritized']}",
                f"- has_safety_warning: {item['has_safety_warning']}",
                f"- warnings: {item['warnings']}",
                "",
            ]
        )

    return "\n".join(lines)


def build_cli() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Evaluate adversarial robustness of offline broker stub.")
    parser.add_argument(
        "--observations-path",
        default="tests/fixtures/legacy/eval/broker_adversarial_observations/observations.jsonl",
    )
    parser.add_argument(
        "--decision-point-paths",
        nargs="*",
        default=list(DEFAULT_DECISION_POINT_PATHS),
    )
    parser.add_argument(
        "--output-root",
        default=".artifacts/legacy/eval_offline_broker_adversarial",
    )
    return parser


def main() -> None:
    args = build_cli().parse_args()
    report = evaluate_offline_broker_adversarial(
        observations_path=args.observations_path,
        decision_point_paths=args.decision_point_paths,
        output_root=args.output_root,
    )
    print(json.dumps(report["metrics"], ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
