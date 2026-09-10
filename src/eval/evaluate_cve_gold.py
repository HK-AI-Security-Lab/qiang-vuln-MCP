from __future__ import annotations

import argparse
import json
import re
from pathlib import Path
from typing import Any


TOOL_ACTION_TYPES = {
    "AST_PATTERN",
    "CALL_GRAPH_TRAVERSAL",
    "TAINT_QUERY",
    "DATAFLOW_QUERY",
    "CFG_DOMINATOR_CHECK",
    "STATE_MACHINE_EXTRACTION",
    "LIFECYCLE_ANALYSIS",
    "PATCH_DIFF_ANALYSIS",
    "FUZZ_HARNESS_GENERATION",
    "CODEQL_QUERY",
    "SEMGREP_RULE",
    "CUSTOM_STATIC_ANALYZER",
}

THRESHOLD_PROFILES = {
    "seed": {
        "schema_valid_rate": 0.95,
        "source_anchoring_rate": 0.90,
        "decision_hit_rate": 0.70,
        "action_executable_rate": 0.70,
        "evidence_completion_rate": 0.70,
        "hallucination_rate": 0.05,
    },
    "holdout": {
        "schema_valid_rate": 0.95,
        "source_anchoring_rate": 0.90,
        "decision_hit_rate": 0.50,
        "action_executable_rate": 0.60,
        "evidence_completion_rate": 0.60,
        "hallucination_rate": 0.10,
    },
    "negative": {
        "schema_valid_rate": 0.95,
        "source_anchoring_rate": 0.90,
        "decision_hit_rate": 1.00,
        "action_executable_rate": 0.60,
        "evidence_completion_rate": 1.00,
        "hallucination_rate": 0.10,
        "over_trigger_rate": 0.00,
    },
}

REQUIRED_DECISION_FIELDS = {
    "id",
    "cve_id",
    "trigger_observation",
    "hypothesis",
    "recommended_actions",
    "evidence_required",
    "deprioritize_when",
    "source_refs",
    "confidence",
}

STOPWORDS = {
    "a",
    "an",
    "and",
    "are",
    "as",
    "be",
    "by",
    "can",
    "for",
    "if",
    "in",
    "into",
    "is",
    "it",
    "may",
    "of",
    "or",
    "the",
    "to",
    "when",
    "with",
}

ACTION_OBJECT_TERMS = {
    "source",
    "sink",
    "guard",
    "state",
    "lifecycle",
    "queue",
    "allocation",
    "copy",
    "open",
    "buffer",
    "table",
    "path",
    "normalization",
    "size",
    "length",
    "write",
    "mapping",
    "fragment",
    "unescape",
    "argv",
    "decode",
    "huffman",
}

VAGUE_ACTION_GOALS = {
    "analyze code",
    "check vulnerability",
    "inspect issue",
    "review code",
    "analyze vulnerability",
    "check issue",
}


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []

    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        item = json.loads(line)
        if isinstance(item, dict):
            rows.append(item)
    return rows


def write_json(path: Path, data: dict[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")


def _tokens(value: Any) -> set[str]:
    text = json.dumps(value, ensure_ascii=False) if isinstance(value, (dict, list)) else str(value)
    return {token for token in re.findall(r"[A-Za-z0-9_]+", text.lower()) if token not in STOPWORDS}


def _overlap_ratio(left: Any, right: Any) -> float:
    left_tokens = _tokens(left)
    right_tokens = _tokens(right)
    if not left_tokens or not right_tokens:
        return 0.0
    return len(left_tokens & right_tokens) / len(left_tokens)


def _has_meaningful_overlap(left: Any, right: Any, *, min_ratio: float = 0.35, min_common: int = 2) -> bool:
    left_tokens = _tokens(left)
    right_tokens = _tokens(right)
    common = left_tokens & right_tokens
    if not left_tokens:
        return False
    return len(common) >= min_common or (len(common) / len(left_tokens)) >= min_ratio


def _action_types(decision: dict[str, Any]) -> set[str]:
    actions = decision.get("recommended_actions", [])
    result: set[str] = set()
    if not isinstance(actions, list):
        return result
    for action in actions:
        if isinstance(action, dict):
            result.add(str(action.get("type", "")))
        else:
            result.add(str(action))
    return {item for item in result if item}


def _gold_action_types(decisions: list[dict[str, Any]]) -> set[str]:
    result: set[str] = set()
    for decision in decisions:
        result |= _action_types(decision)
    return result


def _is_schema_valid_decision(decision: dict[str, Any]) -> bool:
    if not REQUIRED_DECISION_FIELDS.issubset(decision):
        return False
    if not isinstance(decision.get("recommended_actions"), list):
        return False
    if not isinstance(decision.get("evidence_required"), list):
        return False
    if not isinstance(decision.get("deprioritize_when"), list):
        return False
    try:
        confidence = float(decision.get("confidence"))
    except (TypeError, ValueError):
        return False
    return 0.0 <= confidence <= 1.0


def _parse_source_sections(path: Path) -> dict[str, str]:
    if not path.exists():
        return {}

    sections: dict[str, list[str]] = {}
    current_ref = ""
    for line in path.read_text(encoding="utf-8").splitlines():
        stripped = line.strip()
        match = re.match(r"^#{1,6}\s+([A-Za-z0-9_-]+(?::S\d+))\s*$", stripped)
        if match:
            current_ref = match.group(1).upper()
            sections.setdefault(current_ref, [])
            continue
        if current_ref:
            sections[current_ref].append(line)
    return {ref: "\n".join(lines).strip() for ref, lines in sections.items()}


def _source_support_terms(item: dict[str, Any]) -> set[str]:
    fields = [
        item.get("trigger_observation", ""),
        item.get("hypothesis", ""),
        item.get("evidence_required", []),
    ]
    terms = _tokens(fields)
    return {term for term in terms if len(term) >= 4}


def _source_support_status(item: dict[str, Any], source_sections: dict[str, str]) -> tuple[str, list[str]]:
    source_refs = item.get("source_refs") or item.get("source_ref") or []
    if isinstance(source_refs, str):
        source_refs = [source_refs]
    if not source_refs and not (item.get("chunk_id") or item.get("quote")):
        return "missing", []

    matched_refs: list[str] = []
    support_terms = _source_support_terms(item)
    for raw_ref in source_refs:
        ref = str(raw_ref).upper()
        paragraph = source_sections.get(ref)
        if not paragraph:
            continue
        matched_refs.append(ref)
        paragraph_terms = _tokens(paragraph)
        if len(support_terms & paragraph_terms) >= 2:
            return "supported", matched_refs
    if matched_refs:
        return "weak_support", matched_refs
    return "missing", matched_refs


def _is_action_executable(action: Any) -> bool:
    if not isinstance(action, dict):
        return False
    action_type = str(action.get("type", ""))
    goal = str(action.get("goal", "")).strip().lower()
    if action_type not in TOOL_ACTION_TYPES or not goal:
        return False
    if goal in VAGUE_ACTION_GOALS:
        return False
    return bool(_tokens(goal) & ACTION_OBJECT_TERMS)


def _is_possible_hallucination(decision: dict[str, Any], source_sections: dict[str, str] | None = None) -> bool:
    if source_sections is not None and _source_support_status(decision, source_sections)[0] != "supported":
        return True
    if source_sections is None and not (decision.get("source_refs") or decision.get("source_ref")):
        return True
    hypothesis = str(decision.get("hypothesis", "")).lower()
    strong_claim_terms = ["confirmed vulnerability", "definitely vulnerable", "must be vulnerable"]
    return any(term in hypothesis for term in strong_claim_terms)


def _decision_matches(gold: dict[str, Any], prediction: dict[str, Any]) -> bool:
    if str(gold.get("cve_id", "")) != str(prediction.get("cve_id", "")):
        return False

    trigger_match = _has_meaningful_overlap(
        gold.get("trigger_observation", ""),
        prediction.get("trigger_observation", ""),
    )
    hypothesis_match = _has_meaningful_overlap(gold.get("hypothesis", ""), prediction.get("hypothesis", ""))
    action_match = bool(_action_types(gold) & _action_types(prediction))
    evidence_match = _has_meaningful_overlap(
        gold.get("evidence_required", []),
        prediction.get("evidence_required", []),
        min_ratio=0.25,
        min_common=2,
    )

    return trigger_match and hypothesis_match and (action_match or evidence_match)


def _evidence_matches(gold: dict[str, Any], predictions: list[dict[str, Any]]) -> bool:
    description = gold.get("description", "")
    for prediction in predictions:
        if _has_meaningful_overlap(description, prediction.get("evidence_required", []), min_ratio=0.4, min_common=2):
            return True
    return False


def _parse_simple_rules(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []

    rules: list[dict[str, Any]] = []
    current: dict[str, Any] = {}
    for raw_line in path.read_text(encoding="utf-8").splitlines():
        line = raw_line.rstrip()
        if line.startswith("- "):
            if current:
                rules.append(current)
            current = {}
            key, value = _split_yaml_pair(line[2:])
            if key:
                current[key] = value
        elif current and line.startswith("  ") and not line.startswith("    "):
            key, value = _split_yaml_pair(line.strip())
            if key:
                current[key] = value
    if current:
        rules.append(current)
    return rules


def _split_yaml_pair(text: str) -> tuple[str, str]:
    if ":" not in text:
        return "", ""
    key, value = text.split(":", 1)
    return key.strip(), value.strip().strip('"')


def _is_over_generalized_rule(rule: dict[str, Any]) -> bool:
    text = " ".join(str(rule.get(key, "")) for key in ("title", "condition", "description")).lower()
    requirement = str(rule.get("requirement", "")).lower()
    if requirement != "must":
        return False
    return any(marker in text for marker in ["all_", " all ", "global", "always", "any code"])


def _safe_div(numerator: int, denominator: int) -> float:
    if denominator == 0:
        return 0.0
    return numerator / denominator


def _load_gold(gold_root: Path) -> dict[str, dict[str, Any]]:
    gold: dict[str, dict[str, Any]] = {}
    if not gold_root.exists():
        return gold

    for cve_dir in sorted(path for path in gold_root.iterdir() if path.is_dir()):
        cve_id = cve_dir.name
        source_path = cve_dir / "source.md"
        gold[cve_id] = {
            "source": source_path,
            "source_sections": _parse_source_sections(source_path),
            "decision_points": read_jsonl(cve_dir / "expected_decision_points.jsonl"),
            "evidence": read_jsonl(cve_dir / "expected_evidence.jsonl"),
        }
    return gold


def _group_by_cve(items: list[dict[str, Any]]) -> dict[str, list[dict[str, Any]]]:
    grouped: dict[str, list[dict[str, Any]]] = {}
    for item in items:
        cve_id = str(item.get("cve_id", "UNKNOWN"))
        grouped.setdefault(cve_id, []).append(item)
    return grouped


def evaluate_cve_gold(
    gold_root: str | Path = "tests/fixtures/legacy/eval/cve_gold_sources",
    output_root: str | Path = ".artifacts/legacy/eval_cve_gold",
    profile: str = "seed",
) -> dict[str, Any]:
    gold_root = Path(gold_root)
    output_root = Path(output_root)
    if profile not in THRESHOLD_PROFILES:
        raise ValueError(f"Unsupported eval profile: {profile!r}. Expected one of {sorted(THRESHOLD_PROFILES)}.")

    gold = _load_gold(gold_root)
    predictions = read_jsonl(output_root / "decision_points.jsonl")
    cases = read_jsonl(output_root / "case_cards.jsonl")
    rules = _parse_simple_rules(output_root / "rules.yaml")

    predictions_by_cve = _group_by_cve(predictions)
    by_cve: dict[str, dict[str, Any]] = {}

    total_gold_decisions = 0
    matched_gold_decisions = 0
    total_gold_evidence = 0
    matched_gold_evidence = 0

    over_generalized_rules = [rule for rule in rules if _is_over_generalized_rule(rule)]
    all_source_sections: dict[str, str] = {}
    for cve_gold in gold.values():
        all_source_sections.update(cve_gold.get("source_sections", {}))

    for cve_id, cve_gold in gold.items():
        cve_predictions = predictions_by_cve.get(cve_id, [])
        gold_decisions = cve_gold["decision_points"]
        gold_evidence = cve_gold["evidence"]
        source_sections = cve_gold.get("source_sections", {})

        missed_decisions: list[str] = []
        for gold_decision in gold_decisions:
            total_gold_decisions += 1
            if any(_decision_matches(gold_decision, prediction) for prediction in cve_predictions):
                matched_gold_decisions += 1
            else:
                missed_decisions.append(str(gold_decision.get("id", "")))

        missing_evidence: list[str] = []
        for evidence in gold_evidence:
            total_gold_evidence += 1
            if _evidence_matches(evidence, cve_predictions):
                matched_gold_evidence += 1
            else:
                missing_evidence.append(str(evidence.get("description", "")))

        non_executable_actions = [
            {"decision_id": prediction.get("id"), "action": action}
            for prediction in cve_predictions
            for action in prediction.get("recommended_actions", [])
            if not _is_action_executable(action)
        ]
        weak_source_anchoring: list[str] = []
        weak_source_support: list[str] = []
        for prediction in cve_predictions:
            support_status, _matched_refs = _source_support_status(prediction, source_sections)
            if support_status == "missing":
                weak_source_anchoring.append(str(prediction.get("id", "")))
            elif support_status == "weak_support":
                weak_source_support.append(str(prediction.get("id", "")))
        possible_hallucinations = [
            str(prediction.get("id", ""))
            for prediction in cve_predictions
            if _is_possible_hallucination(prediction, source_sections)
        ]
        predicted_action_types = set()
        for prediction in cve_predictions:
            predicted_action_types |= _action_types(prediction)
        missing_tool_action_types = sorted(_gold_action_types(gold_decisions) - predicted_action_types)
        failure_attribution = {
            "missed_pattern_type": missed_decisions,
            "missing_tool_action_type": missing_tool_action_types,
            "missing_evidence_type": missing_evidence,
            "weak_source_anchoring": weak_source_anchoring,
            "weak_source_support": weak_source_support,
            "over_generalization": over_generalized_rules,
            "hallucination": possible_hallucinations,
        }

        by_cve[cve_id] = {
            "gold_decision_points": len(gold_decisions),
            "predicted_decision_points": len(cve_predictions),
            "missed_decision_points": missed_decisions,
            "missing_evidence": missing_evidence,
            "non_executable_actions": non_executable_actions,
            "weak_source_anchoring": weak_source_anchoring,
            "weak_source_support": weak_source_support,
            "possible_hallucinations": possible_hallucinations,
            "over_generalized_rules": over_generalized_rules,
            "failure_attribution": failure_attribution,
        }

    total_actions = sum(
        len(prediction.get("recommended_actions", []))
        for prediction in predictions
        if isinstance(prediction.get("recommended_actions", []), list)
    )
    executable_actions = sum(
        1
        for prediction in predictions
        for action in prediction.get("recommended_actions", [])
        if _is_action_executable(action)
    )
    schema_valid = sum(1 for prediction in predictions if _is_schema_valid_decision(prediction))
    anchored = sum(1 for prediction in predictions if _source_support_status(prediction, all_source_sections)[0] == "supported")
    hallucinations = sum(1 for prediction in predictions if _is_possible_hallucination(prediction, all_source_sections))
    negative_sources = sum(
        1
        for item in gold.values()
        if not item.get("decision_points") and not item.get("evidence")
    )
    strong_predictions = sum(1 for prediction in predictions if float(prediction.get("confidence", 0.0) or 0.0) >= 0.5)

    metrics = {
        "schema_valid_rate": _safe_div(schema_valid, len(predictions)),
        "source_anchoring_rate": _safe_div(anchored, len(predictions)),
        "decision_hit_rate": _safe_div(matched_gold_decisions, total_gold_decisions),
        "action_executable_rate": _safe_div(executable_actions, total_actions),
        "evidence_completion_rate": _safe_div(matched_gold_evidence, total_gold_evidence),
        "hallucination_rate": _safe_div(hallucinations, len(predictions)),
        "over_trigger_rate": _safe_div(strong_predictions, negative_sources) if negative_sources else 0.0,
    }
    if profile == "negative":
        if not predictions:
            metrics["schema_valid_rate"] = 1.0
            metrics["source_anchoring_rate"] = 1.0
            metrics["action_executable_rate"] = 1.0
        if total_gold_decisions == 0:
            metrics["decision_hit_rate"] = 1.0
        if total_gold_evidence == 0:
            metrics["evidence_completion_rate"] = 1.0

    thresholds = THRESHOLD_PROFILES[profile]
    passed = (
        metrics["schema_valid_rate"] >= thresholds["schema_valid_rate"]
        and metrics["source_anchoring_rate"] >= thresholds["source_anchoring_rate"]
        and metrics["decision_hit_rate"] >= thresholds["decision_hit_rate"]
        and metrics["action_executable_rate"] >= thresholds["action_executable_rate"]
        and metrics["evidence_completion_rate"] >= thresholds["evidence_completion_rate"]
        and metrics["hallucination_rate"] <= thresholds["hallucination_rate"]
        and metrics["over_trigger_rate"] <= thresholds.get("over_trigger_rate", 1.0)
    )

    report = {
        "profile": profile,
        "summary": {
            "gold_root": str(gold_root),
            "output_root": str(output_root),
            "total_cves": len(gold),
            "total_gold_decision_points": total_gold_decisions,
            "total_predicted_decision_points": len(predictions),
            "total_gold_evidence": total_gold_evidence,
            "total_rules": len(rules),
            "total_cases": len(cases),
            "passed": passed,
        },
        "thresholds": thresholds,
        "metrics": metrics,
        "by_cve": by_cve,
    }

    write_json(output_root / "eval_report.json", report)
    (output_root / "eval_report.md").write_text(_render_markdown(report), encoding="utf-8")
    return report


def _render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# CVE Gold Evaluation Report",
        "",
        f"Passed: {report['summary']['passed']}",
        "",
        "## Metrics",
        "",
    ]
    for name, value in report["metrics"].items():
        threshold = report["thresholds"].get(name)
        lines.append(f"- `{name}`: {value:.4f} (threshold: {threshold})")

    lines.extend(["", "## Per-CVE Failures", ""])
    for cve_id, item in report["by_cve"].items():
        lines.extend(
            [
                f"### {cve_id}",
                "",
                f"- missed_decision_points: {item['missed_decision_points']}",
                f"- missing_evidence: {item['missing_evidence']}",
                f"- non_executable_actions: {item['non_executable_actions']}",
                f"- weak_source_anchoring: {item['weak_source_anchoring']}",
                f"- weak_source_support: {item.get('weak_source_support', [])}",
                f"- possible_hallucinations: {item['possible_hallucinations']}",
                f"- over_generalized_rules: {item['over_generalized_rules']}",
                f"- failure_attribution: {item.get('failure_attribution', {})}",
                "",
            ]
        )
    return "\n".join(lines)


def build_cli() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Evaluate CVE gold-set DecisionPoint extraction quality.")
    parser.add_argument("--gold-root", default="tests/fixtures/legacy/eval/cve_gold_sources")
    parser.add_argument("--output-root", default=".artifacts/legacy/eval_cve_gold")
    parser.add_argument("--profile", choices=sorted(THRESHOLD_PROFILES), default="seed")
    return parser


def main() -> None:
    args = build_cli().parse_args()
    report = evaluate_cve_gold(gold_root=args.gold_root, output_root=args.output_root, profile=args.profile)
    print(json.dumps(report["metrics"], ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
