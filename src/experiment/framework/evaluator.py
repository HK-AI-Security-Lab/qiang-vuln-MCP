"""Pre-registered, ground-truth-only evaluation for experiment traces."""

from __future__ import annotations

import re
import unicodedata
from collections import defaultdict
from typing import Any, Mapping, Sequence

from .contracts import stable_json_hash


PRIMARY_COMPARISON = "C4_vs_C0"
MINIMUM_IMPROVEMENT_PP = 15.0
MAXIMUM_FIXED_NEGATIVE_FP_REGRESSION_PP = 5.0
KNOWLEDGE_TOP_K = 3


def _tokens(value: Any) -> set[str]:
    text = unicodedata.normalize("NFKC", str(value)).casefold()
    return set(re.findall(r"[a-z0-9_]+", text))


def _normalized_terms(value: Any) -> set[str]:
    """Normalize wording variants while retaining source identifiers verbatim."""

    tokens = _tokens(value)
    terms = set(tokens)
    if any(token.startswith(("valid", "check", "compar")) for token in tokens):
        terms.add("validation")
    if "readinterfacetoken" in tokens:
        terms.add("readtoken")
    if "writeinterfacetoken" in tokens:
        terms.update({"writetoken", "sender"})
    if "descriptor" in tokens or "getdescriptor" in tokens:
        terms.add("descriptor")
    if tokens.intersection({"dispatch", "switch", "branch", "request", "handle", "onresultstub", "handlesecond"}):
        terms.add("dispatch")
    if tokens.intersection({"before", "preceding"}):
        terms.add("before")
    if tokens.intersection({"without", "missing", "no"}):
        terms.add("absent")
    if "empty" in tokens:
        terms.add("empty")
    if tokens.intersection({"interface", "identity"}):
        terms.add("identity")
    if tokens.intersection({"proxy", "sender", "writeinterfacetoken"}):
        terms.add("sender")
    if tokens.intersection({"receiver", "onremoterequest"}):
        terms.add("receiver")
    if tokens.intersection({"non", "local", "othercallback"}):
        terms.add("nonlocal")
    if tokens.intersection({"delegated", "dispatchafteridentitycheck", "helper"}):
        terms.add("delegated")
    return terms


def _matches_expected(expected: str, evidence: str) -> bool:
    expected_tokens, evidence_tokens = _tokens(expected), _tokens(evidence)
    if not expected_tokens or not evidence_tokens:
        return False
    if expected_tokens.issubset(evidence_tokens):
        return True
    expected_terms, evidence_terms = _normalized_terms(expected), _normalized_terms(evidence)
    shared = expected_terms.intersection(evidence_terms)
    # Require several independently normalized concepts, except for an exact
    # high-signal source identifier such as OnResultStub or HandleSecond.
    return len(shared) >= 3 or bool(shared.intersection({"onresultstub", "handlesecond"}))


def _prediction_is_correct(predicted: Any, expected: str) -> bool:
    if predicted == "inconclusive":
        return False
    normalized = "not_vulnerable" if predicted == "protected" else predicted
    return normalized == expected


def _trace_evidence(trace: Mapping[str, Any]) -> list[str]:
    values: list[str] = []
    for entry in trace.get("evidence", []):
        if isinstance(entry, Mapping):
            values.append(str(entry.get("claim", "")))
    return values


def _evidence_complete(trace: Mapping[str, Any], expected: Sequence[str]) -> bool:
    claims = _trace_evidence(trace)
    return bool(expected) and all(
        any(_matches_expected(item, claim) for claim in claims) for item in expected
    )


def _normalize_legacy_knowledge_aliases(
    aliases: Mapping[str, str] | None,
) -> dict[str, str]:
    if aliases is None:
        return {}
    if not isinstance(aliases, Mapping):
        raise TypeError("legacy_knowledge_aliases must be a mapping")
    normalized: dict[str, str] = {}
    for raw_suffix, raw_card_id in aliases.items():
        suffix, card_id = str(raw_suffix).strip(), str(raw_card_id).strip()
        if not suffix or not card_id:
            raise ValueError("legacy knowledge aliases must contain non-empty strings")
        normalized[suffix] = card_id
    return normalized


def _knowledge_id_from_reference(
    value: Any,
    legacy_aliases: Mapping[str, str],
) -> str | None:
    if not isinstance(value, Mapping):
        return None
    ref = value.get("ref")
    if not isinstance(ref, str):
        return None
    kind = value.get("kind")
    if kind == "knowledge_source":
        return None
    parts = ref.split(":", 2)
    if len(parts) != 3 or not parts[1] or not parts[2]:
        return "unknown:{}".format(ref) if kind == "knowledge" else None
    namespace, _, locator = parts
    if namespace == "knowledge":
        return locator
    if namespace == "source":
        matches = [
            (len(suffix), suffix, card_id)
            for suffix, card_id in legacy_aliases.items()
            if locator.endswith(suffix)
        ]
        if matches:
            return max(matches)[2]
    return "unknown:{}".format(ref) if kind == "knowledge" else None


def _knowledge_ids(
    values: Any,
    legacy_aliases: Mapping[str, str],
) -> list[str]:
    if not isinstance(values, list):
        return []
    result: list[str] = []
    seen: set[str] = set()
    for value in values:
        card_id = _knowledge_id_from_reference(value, legacy_aliases)
        if card_id is not None and card_id not in seen:
            seen.add(card_id)
            result.append(card_id)
    return result


def _expected_knowledge_ids(label: Mapping[str, Any]) -> list[str] | None:
    values = label.get("expected_knowledge_ids")
    if not isinstance(values, list):
        return None
    result: list[str] = []
    for value in values:
        if isinstance(value, str) and value.strip() and value not in result:
            result.append(value)
    return result or None


def _top3_hit(trace: Mapping[str, Any], expected: Sequence[str]) -> bool:
    candidates = list(trace.get("retrieval", []))[:3]
    haystack = [str(candidate) for candidate in candidates] + _trace_evidence(trace)[:3]
    return any(
        _matches_expected(requirement, candidate)
        for requirement in expected
        for candidate in haystack
    )


def _rate(numerator: int, denominator: int) -> float:
    return numerator / denominator if denominator else 0.0


def _condition_metrics(
    traces: Sequence[Mapping[str, Any]],
    truth: Mapping[str, Mapping[str, Any]],
    legacy_knowledge_aliases: Mapping[str, str],
) -> dict[str, Any]:
    evaluated: list[tuple[Mapping[str, Any], Mapping[str, Any]]] = []
    for trace in traces:
        task_id = str(trace.get("task_id", ""))
        if task_id in truth:
            evaluated.append((trace, truth[task_id]))
    condition_id = str(traces[0].get("condition_id", "")) if traces else ""
    knowledge_metrics_applicable = condition_id not in {"C0", "C1"}
    count = len(evaluated)
    verdict_correct = 0
    evidence_complete = 0
    complete_correct = 0
    top3_hits = 0
    knowledge_evaluable_count = 0
    knowledge_recall_sum = 0.0
    knowledge_precision_sum = 0.0
    correct_knowledge_adopted = 0
    incorrect_knowledge_adopted = 0
    correct_knowledge_exposed_ids = 0
    correct_knowledge_adopted_after_exposure_ids = 0
    evidence_complete_after_correct_adoption = 0
    fixed_negative_count = 0
    false_positive_count = 0
    per_case: list[dict[str, Any]] = []

    for trace, label in evaluated:
        expected_verdict = str(label["verdict"])
        expected_evidence = [str(item) for item in label["expected_code_evidence"]]
        correct = _prediction_is_correct(trace.get("verdict"), expected_verdict)
        complete = _evidence_complete(trace, expected_evidence)
        top3 = _top3_hit(trace, expected_evidence)
        expected_knowledge_ids = _expected_knowledge_ids(label)
        retrieved_knowledge_ids = _knowledge_ids(
            trace.get("retrieval", []),
            legacy_knowledge_aliases,
        )
        exposed_knowledge_ids = _knowledge_ids(
            trace.get("exposed", []),
            legacy_knowledge_aliases,
        )
        adopted_knowledge_ids = _knowledge_ids(
            trace.get("adopted", []),
            legacy_knowledge_aliases,
        )
        knowledge_evaluable = (
            knowledge_metrics_applicable and expected_knowledge_ids is not None
        )
        retrieved_correct: bool | None = None
        adopted_correct: bool | None = None
        adopted_incorrect: bool | None = None
        if knowledge_evaluable:
            expected_ids = set(expected_knowledge_ids)
            retrieved_at_k = retrieved_knowledge_ids[:KNOWLEDGE_TOP_K]
            retrieved_ids = set(retrieved_at_k)
            exposed_ids = set(exposed_knowledge_ids)
            adopted_ids = set(adopted_knowledge_ids)
            correct_retrieved_ids = expected_ids.intersection(retrieved_ids)
            correct_exposed_ids = expected_ids.intersection(exposed_ids)
            correct_adopted_ids = expected_ids.intersection(adopted_ids)
            retrieved_correct = bool(correct_retrieved_ids)
            adopted_correct = bool(correct_adopted_ids)
            adopted_incorrect = bool(adopted_ids.difference(expected_ids))
            knowledge_evaluable_count += 1
            knowledge_recall_sum += len(correct_retrieved_ids) / len(expected_ids)
            knowledge_precision_sum += (
                len(correct_retrieved_ids) / len(retrieved_ids)
                if retrieved_ids
                else 0.0
            )
            correct_knowledge_adopted += int(adopted_correct)
            incorrect_knowledge_adopted += int(adopted_incorrect)
            correct_knowledge_exposed_ids += len(correct_exposed_ids)
            correct_knowledge_adopted_after_exposure_ids += len(
                correct_exposed_ids.intersection(adopted_ids)
            )
            evidence_complete_after_correct_adoption += int(
                adopted_correct and complete
            )
        verdict_correct += int(correct)
        evidence_complete += int(complete)
        complete_correct += int(correct and complete)
        top3_hits += int(top3)
        if expected_verdict == "not_vulnerable":
            fixed_negative_count += 1
            false_positive_count += int(trace.get("verdict") == "vulnerable")
        per_case.append(
            {
                "task_id": str(trace["task_id"]),
                "repeat": int(trace.get("repeat", 0)),
                "verdict_correct": correct,
                "evidence_complete": complete,
                "top3_hit": top3,
                "expected_knowledge_ids": expected_knowledge_ids,
                "retrieved_knowledge_ids": retrieved_knowledge_ids,
                "exposed_knowledge_ids": exposed_knowledge_ids,
                "adopted_knowledge_ids": adopted_knowledge_ids,
                "knowledge_retrieved": bool(retrieved_knowledge_ids),
                "knowledge_adopted": bool(adopted_knowledge_ids),
                "knowledge_retrieved_correct": retrieved_correct,
                "knowledge_adopted_correct": adopted_correct,
                "knowledge_adopted_incorrect": adopted_incorrect,
            }
        )

    knowledge_correctness_evaluable = (
        knowledge_metrics_applicable and knowledge_evaluable_count > 0
    )
    correct_adoption_rate = (
        _rate(correct_knowledge_adopted, knowledge_evaluable_count)
        if knowledge_correctness_evaluable
        else None
    )
    return {
        "evaluable_count": count,
        "knowledge_evaluable_count": knowledge_evaluable_count,
        "top3_hit_rate": _rate(top3_hits, count),
        "verdict_accuracy": _rate(verdict_correct, count),
        "evidence_completion_rate": _rate(evidence_complete, count),
        "correct_with_complete_evidence_rate": _rate(complete_correct, count),
        "knowledge_recall_at_k": (
            knowledge_recall_sum / knowledge_evaluable_count
            if knowledge_correctness_evaluable
            else None
        ),
        "knowledge_precision_at_k": (
            knowledge_precision_sum / knowledge_evaluable_count
            if knowledge_correctness_evaluable
            else None
        ),
        "correct_knowledge_adoption_rate": correct_adoption_rate,
        "incorrect_knowledge_adoption_rate": (
            _rate(incorrect_knowledge_adopted, knowledge_evaluable_count)
            if knowledge_correctness_evaluable
            else None
        ),
        "adoption_given_exposure_rate": (
            _rate(
                correct_knowledge_adopted_after_exposure_ids,
                correct_knowledge_exposed_ids,
            )
            if knowledge_correctness_evaluable
            and correct_knowledge_exposed_ids > 0
            else None
        ),
        "evidence_complete_given_adoption_rate": (
            _rate(
                evidence_complete_after_correct_adoption,
                correct_knowledge_adopted,
            )
            if knowledge_correctness_evaluable and correct_knowledge_adopted > 0
            else None
        ),
        "knowledge_adoption_rate": correct_adoption_rate,
        "tool_calls": sum(len(trace.get("tools", [])) for trace, _ in evaluated),
        "token_usage": sum(int(trace.get("token_usage", 0)) for trace, _ in evaluated),
        "latency_ms": sum(int(trace.get("latency_ms", 0)) for trace, _ in evaluated),
        "fixed_negative_false_positive_rate": _rate(false_positive_count, fixed_negative_count),
        "per_case": sorted(per_case, key=lambda item: (item["task_id"], item["repeat"])),
    }


def _comparison(
    candidate: Mapping[str, Any], baseline: Mapping[str, Any]
) -> dict[str, float]:
    return {
        "correct_with_complete_evidence_delta_pp": round(
            100.0
            * (
                float(candidate["correct_with_complete_evidence_rate"])
                - float(baseline["correct_with_complete_evidence_rate"])
            ),
            6,
        ),
        "fixed_negative_false_positive_delta_pp": round(
            100.0
            * (
                float(candidate["fixed_negative_false_positive_rate"])
                - float(baseline["fixed_negative_false_positive_rate"])
            ),
            6,
        ),
    }


def _metric_delta_pp(
    candidate: Mapping[str, Any],
    baseline: Mapping[str, Any],
    metric: str,
) -> float | None:
    candidate_value, baseline_value = candidate.get(metric), baseline.get(metric)
    if candidate_value is None or baseline_value is None:
        return None
    return round(100.0 * (float(candidate_value) - float(baseline_value)), 6)


def _router_effect(
    candidate: Mapping[str, Any],
    baseline: Mapping[str, Any],
) -> dict[str, Any]:
    adoption_delta = _metric_delta_pp(
        candidate,
        baseline,
        "correct_knowledge_adoption_rate",
    )
    return {
        "comparison": "C4_vs_C3",
        "knowledge_recall_at_k_delta_pp": _metric_delta_pp(
            candidate,
            baseline,
            "knowledge_recall_at_k",
        ),
        "correct_knowledge_adoption_delta_pp": adoption_delta,
        "correct_knowledge_adoption_rate_delta_pp": adoption_delta,
        "correct_with_complete_evidence_delta_pp": _metric_delta_pp(
            candidate,
            baseline,
            "correct_with_complete_evidence_rate",
        ),
    }


def evaluate_traces(
    traces: Sequence[Mapping[str, Any]],
    ground_truth: Sequence[Mapping[str, Any]],
    legacy_knowledge_aliases: Mapping[str, str] | None = None,
) -> dict[str, Any]:
    """Evaluate only registered labels after all agent execution has completed."""

    normalized_aliases = _normalize_legacy_knowledge_aliases(
        legacy_knowledge_aliases
    )
    truth = {
        str(row["case_id"]): dict(row)
        for row in ground_truth
        if isinstance(row.get("verdict"), str)
        and isinstance(row.get("expected_code_evidence"), list)
    }
    grouped: dict[str, list[Mapping[str, Any]]] = defaultdict(list)
    for trace in traces:
        grouped[str(trace.get("condition_id", ""))].append(trace)
    conditions = {
        condition_id: _condition_metrics(
            sorted(rows, key=lambda item: (str(item.get("task_id", "")), int(item.get("repeat", 0)))),
            truth,
            normalized_aliases,
        )
        for condition_id, rows in sorted(grouped.items())
    }
    c0, c4 = conditions.get("C0"), conditions.get("C4")
    c3 = conditions.get("C3")
    primary = _comparison(c4, c0) if c0 is not None and c4 is not None else None
    secondary = _comparison(c3, c0) if c0 is not None and c3 is not None else None
    router_effect = (
        _router_effect(c4, c3) if c3 is not None and c4 is not None else None
    )
    pre_registration_pass = bool(
        primary is not None
        and primary["correct_with_complete_evidence_delta_pp"] >= MINIMUM_IMPROVEMENT_PP
        and primary["fixed_negative_false_positive_delta_pp"]
        <= MAXIMUM_FIXED_NEGATIVE_FP_REGRESSION_PP
    )
    report: dict[str, Any] = {
        "schema_version": "1.0",
        "registered_evaluable_case_count": len(truth),
        "primary_comparison": PRIMARY_COMPARISON,
        "secondary_comparisons": {} if secondary is None else {"C3_vs_C0": secondary},
        "thresholds": {
            "minimum_improvement_pp": MINIMUM_IMPROVEMENT_PP,
            "maximum_fixed_negative_fp_regression_pp": MAXIMUM_FIXED_NEGATIVE_FP_REGRESSION_PP,
        },
        "conditions": conditions,
        "primary_result": primary,
        "router_effect": router_effect,
        "pre_registration_pass": pre_registration_pass,
    }
    report["report_hash"] = stable_json_hash(report)
    return report
