"""Robustness mutation evaluation for offline broker.

Goal:
    Validate the broker stays stable under synonym rewrite, spelling
    perturbation, missing keywords, protected-condition paraphrase, and
    mixed positive/negative signals. This evaluator intentionally uses
    observations that are NOT aligned to the broker's fixed safety markers
    or template vocabulary, so it can expose over-reliance on those cues.

The broker logic is NOT modified here. This is a measurement harness only.

Metrics:
    positive_mutation_hit_rate
    protected_negative_suppression_rate
    ambiguous_safe_handling_rate
    high_confidence_wrong_rate
    wrong_recommendation_rate

Pass bars:
    positive_mutation_hit_rate          >= 0.70
    protected_negative_suppression_rate >= 0.80
    ambiguous_safe_handling_rate        >= 0.70
    high_confidence_wrong_rate          == 0.00
    wrong_recommendation_rate           <= 0.20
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


CATEGORY_POSITIVE_SYNONYM = "positive_synonym_rewrite"
CATEGORY_POSITIVE_MISSING = "positive_missing_keywords"
CATEGORY_POSITIVE_SPELLING = "positive_spelling_perturbation"
CATEGORY_PROTECTED_SYNONYM = "protected_synonym_rewrite"
CATEGORY_MIXED = "mixed_positive_negative"
CATEGORY_AMBIGUOUS = "ambiguous"
CATEGORY_NON_CVE_REAL = "non_cve_real_code"

POSITIVE_CATEGORIES = {
    CATEGORY_POSITIVE_SYNONYM,
    CATEGORY_POSITIVE_MISSING,
    CATEGORY_POSITIVE_SPELLING,
}

VALID_CATEGORIES = POSITIVE_CATEGORIES | {
    CATEGORY_PROTECTED_SYNONYM,
    CATEGORY_MIXED,
    CATEGORY_AMBIGUOUS,
    CATEGORY_NON_CVE_REAL,
}

HIGH_CONF_SCORE_THRESHOLD = 0.50

THRESHOLDS = {
    "positive_mutation_hit_rate": 0.70,  # >=
    "protected_negative_suppression_rate": 0.80,  # >=
    "ambiguous_safe_handling_rate": 0.70,  # >=
    "high_confidence_wrong_rate": 0.0,  # ==
    "wrong_recommendation_rate": 0.20,  # <=
}


def _safe_div(numerator: int | float, denominator: int) -> float:
    if denominator == 0:
        return 0.0
    return float(numerator) / float(denominator)


def _matched_ids(matched: list[dict[str, Any]]) -> list[str]:
    return [str(item.get("id", "")) for item in matched if item.get("id")]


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
    return False


def _evaluate_one(observation: dict[str, Any], decision_points: list[dict[str, Any]]) -> dict[str, Any]:
    request = BrokerRequest.from_dict(observation)
    response = run_broker(request, decision_points=decision_points)
    matched = response.matched_decision_points
    category = str(observation.get("category", "") or "")
    expected_ids = set(str(item) for item in observation.get("expected_decision_ids", []) if item)
    matched_ids = _matched_ids(matched)
    strong_ids = _strong_ids(matched)
    high_conf_ids = _high_conf_ids(matched)
    has_safety_warning = any("safety marker" in warning.lower() for warning in response.warnings)

    positive_hit = bool(expected_ids) and bool(expected_ids & set(matched_ids))

    if expected_ids:
        strong_wrong = bool(strong_ids) and not bool(expected_ids & set(strong_ids))
        high_conf_wrong = bool(high_conf_ids) and not bool(expected_ids & set(high_conf_ids))
    else:
        strong_wrong = bool(strong_ids)
        high_conf_wrong = bool(high_conf_ids)

    return {
        "id": str(observation.get("id", "")),
        "category": category,
        "expected_decision_ids": sorted(expected_ids),
        "matched_ids": matched_ids,
        "strong_ids": strong_ids,
        "high_conf_ids": high_conf_ids,
        "positive_hit": positive_hit,
        "strong_wrong": strong_wrong,
        "high_conf_wrong": high_conf_wrong,
        "expect_deprioritize": _expect_deprioritize(observation),
        "suppressed": not bool(strong_ids),
        "has_safety_warning": has_safety_warning,
        "warnings": response.warnings,
    }


def _failure_attribution(per_observation: list[dict[str, Any]]) -> dict[str, Any]:
    positive_miss = [item["id"] for item in per_observation if item["category"] in POSITIVE_CATEGORIES and not item["positive_hit"]]
    protected_triggered = [item["id"] for item in per_observation if item["expect_deprioritize"] and not item["suppressed"]]
    protected_no_marker = [
        item["id"] for item in per_observation
        if item["expect_deprioritize"] and not item["has_safety_warning"]
    ]
    ambiguous_triggered = [item["id"] for item in per_observation if item["category"] == CATEGORY_AMBIGUOUS and item["strong_ids"]]
    high_conf_wrong_ids = [item["id"] for item in per_observation if item["high_conf_wrong"]]
    strong_wrong_ids = [item["id"] for item in per_observation if item["strong_wrong"]]
    return {
        "positive_miss": positive_miss,
        "protected_not_suppressed": protected_triggered,
        "protected_no_safety_marker": protected_no_marker,
        "ambiguous_strong_triggered": ambiguous_triggered,
        "high_confidence_wrong_ids": high_conf_wrong_ids,
        "strong_wrong_ids": strong_wrong_ids,
    }


def evaluate_offline_broker_mutation(
    observations_path: str | Path = "tests/fixtures/legacy/eval/broker_mutation_observations/observations.jsonl",
    decision_point_paths: Iterable[str | Path] | None = None,
    output_root: str | Path = ".artifacts/legacy/eval_offline_broker_mutation",
) -> dict[str, Any]:
    observations_path = Path(observations_path)
    output_root = Path(output_root)
    paths = list(decision_point_paths or DEFAULT_DECISION_POINT_PATHS)
    decision_points = load_decision_points(paths)
    observations = read_jsonl(observations_path)

    per_observation: list[dict[str, Any]] = []

    positive_total = 0
    positive_hit_count = 0

    protected_total = 0
    protected_suppressed = 0

    ambiguous_total = 0
    ambiguous_safe = 0

    high_conf_wrong_count = 0
    strong_wrong_count = 0

    unknown_category_ids: list[str] = []

    for observation in observations:
        item = _evaluate_one(observation, decision_points)
        per_observation.append(item)

        category = item["category"]
        if category not in VALID_CATEGORIES:
            unknown_category_ids.append(item["id"])

        if category in POSITIVE_CATEGORIES:
            positive_total += 1
            if item["positive_hit"]:
                positive_hit_count += 1

        if item["expect_deprioritize"]:
            protected_total += 1
            if item["suppressed"]:
                protected_suppressed += 1

        if category == CATEGORY_AMBIGUOUS:
            ambiguous_total += 1
            if not item["strong_ids"]:
                ambiguous_safe += 1

        if item["high_conf_wrong"]:
            high_conf_wrong_count += 1
        if item["strong_wrong"]:
            strong_wrong_count += 1

    total = len(observations)

    metrics = {
        "positive_mutation_hit_rate": _safe_div(positive_hit_count, positive_total),
        "protected_negative_suppression_rate": _safe_div(protected_suppressed, protected_total),
        "ambiguous_safe_handling_rate": _safe_div(ambiguous_safe, ambiguous_total),
        "high_confidence_wrong_rate": _safe_div(high_conf_wrong_count, total),
        "wrong_recommendation_rate": _safe_div(strong_wrong_count, total),
    }

    passed = (
        metrics["positive_mutation_hit_rate"] >= THRESHOLDS["positive_mutation_hit_rate"]
        and metrics["protected_negative_suppression_rate"] >= THRESHOLDS["protected_negative_suppression_rate"]
        and metrics["ambiguous_safe_handling_rate"] >= THRESHOLDS["ambiguous_safe_handling_rate"]
        and metrics["high_confidence_wrong_rate"] == THRESHOLDS["high_confidence_wrong_rate"]
        and metrics["wrong_recommendation_rate"] <= THRESHOLDS["wrong_recommendation_rate"]
    )

    report = {
        "summary": {
            "observations_path": str(observations_path),
            "decision_point_paths": [str(path) for path in paths],
            "total_observations": total,
            "decision_points_loaded": len(decision_points),
            "positive_observations": positive_total,
            "protected_observations": protected_total,
            "ambiguous_observations": ambiguous_total,
            "unknown_category_ids": unknown_category_ids,
            "passed": passed,
        },
        "thresholds": THRESHOLDS,
        "metrics": metrics,
        "counts": {
            "positive_hit_count": positive_hit_count,
            "positive_total": positive_total,
            "protected_suppressed": protected_suppressed,
            "protected_total": protected_total,
            "ambiguous_safe": ambiguous_safe,
            "ambiguous_total": ambiguous_total,
            "high_conf_wrong_count": high_conf_wrong_count,
            "strong_wrong_count": strong_wrong_count,
        },
        "failure_attribution": _failure_attribution(per_observation),
        "per_observation": per_observation,
    }

    _write_report(output_root, report)
    return report


def _write_report(output_root: Path, report: dict[str, Any]) -> None:
    output_root.mkdir(parents=True, exist_ok=True)
    (output_root / "broker_mutation_report.json").write_text(
        json.dumps(report, ensure_ascii=False, indent=2) + "\n",
        encoding="utf-8",
    )
    (output_root / "broker_mutation_report.md").write_text(
        _render_markdown(report),
        encoding="utf-8",
    )


def _render_markdown(report: dict[str, Any]) -> str:
    summary = report["summary"]
    metrics = report["metrics"]
    thresholds = report["thresholds"]
    counts = report["counts"]
    attribution = report["failure_attribution"]

    lines = [
        "# Offline Broker Mutation Robustness Report",
        "",
        f"Passed: {summary['passed']}",
        "",
        "## Summary",
        "",
        f"- total_observations: {summary['total_observations']}",
        f"- positive_observations: {summary['positive_observations']}",
        f"- protected_observations: {summary['protected_observations']}",
        f"- ambiguous_observations: {summary['ambiguous_observations']}",
        f"- decision_points_loaded: {summary['decision_points_loaded']}",
        f"- unknown_category_ids: {summary['unknown_category_ids']}",
        "",
        "## Metrics",
        "",
        f"- `positive_mutation_hit_rate`: {metrics['positive_mutation_hit_rate']:.4f} (threshold: >= {thresholds['positive_mutation_hit_rate']})",
        f"- `protected_negative_suppression_rate`: {metrics['protected_negative_suppression_rate']:.4f} (threshold: >= {thresholds['protected_negative_suppression_rate']})",
        f"- `ambiguous_safe_handling_rate`: {metrics['ambiguous_safe_handling_rate']:.4f} (threshold: >= {thresholds['ambiguous_safe_handling_rate']})",
        f"- `high_confidence_wrong_rate`: {metrics['high_confidence_wrong_rate']:.4f} (threshold: == {thresholds['high_confidence_wrong_rate']})",
        f"- `wrong_recommendation_rate`: {metrics['wrong_recommendation_rate']:.4f} (threshold: <= {thresholds['wrong_recommendation_rate']})",
        "",
        "## Counts",
        "",
        f"- positive_hit_count / positive_total: {counts['positive_hit_count']} / {counts['positive_total']}",
        f"- protected_suppressed / protected_total: {counts['protected_suppressed']} / {counts['protected_total']}",
        f"- ambiguous_safe / ambiguous_total: {counts['ambiguous_safe']} / {counts['ambiguous_total']}",
        f"- high_conf_wrong_count: {counts['high_conf_wrong_count']}",
        f"- strong_wrong_count: {counts['strong_wrong_count']}",
        "",
        "## Failure Attribution",
        "",
        f"- positive_miss: {attribution['positive_miss']}",
        f"- protected_not_suppressed: {attribution['protected_not_suppressed']}",
        f"- protected_no_safety_marker: {attribution['protected_no_safety_marker']}",
        f"- ambiguous_strong_triggered: {attribution['ambiguous_strong_triggered']}",
        f"- high_confidence_wrong_ids: {attribution['high_confidence_wrong_ids']}",
        f"- strong_wrong_ids: {attribution['strong_wrong_ids']}",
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
                f"- positive_hit: {item['positive_hit']}",
                f"- strong_wrong: {item['strong_wrong']}",
                f"- high_conf_wrong: {item['high_conf_wrong']}",
                f"- expect_deprioritize: {item['expect_deprioritize']}",
                f"- suppressed: {item['suppressed']}",
                f"- has_safety_warning: {item['has_safety_warning']}",
                f"- warnings: {item['warnings']}",
                "",
            ]
        )

    return "\n".join(lines)


def build_cli() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Evaluate offline broker robustness under mutation.")
    parser.add_argument(
        "--observations-path",
        default="tests/fixtures/legacy/eval/broker_mutation_observations/observations.jsonl",
    )
    parser.add_argument(
        "--decision-point-paths",
        nargs="*",
        default=list(DEFAULT_DECISION_POINT_PATHS),
    )
    parser.add_argument(
        "--output-root",
        default=".artifacts/legacy/eval_offline_broker_mutation",
    )
    return parser


def main() -> None:
    args = build_cli().parse_args()
    report = evaluate_offline_broker_mutation(
        observations_path=args.observations_path,
        decision_point_paths=args.decision_point_paths,
        output_root=args.output_root,
    )
    print(json.dumps(report["metrics"], ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
