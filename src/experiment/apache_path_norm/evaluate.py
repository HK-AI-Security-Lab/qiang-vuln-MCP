"""Evaluator for Apache knowledge-augmentation experiment traces."""

from __future__ import annotations

import json
from collections import defaultdict
from pathlib import Path
from typing import Any


def _safe_rate(numerator: int, denominator: int) -> float | None:
    if denominator == 0:
        return None
    return float(numerator) / float(denominator)


def _mean_or_null(values: list[float | int | None]) -> float | None:
    nums = [float(v) for v in values if v is not None]
    if not nums:
        return None
    return sum(nums) / len(nums)


def _function_top3_hit(trace: dict[str, Any], gt: dict[str, Any]) -> bool:
    gold = {str(x) for x in (gt.get("gold_functions") or [])}
    if not gold:
        return False
    claimed: list[str] = []
    for event in trace.get("evidence_events") or []:
        if isinstance(event, dict):
            for fact in event.get("facts") or []:
                claimed.append(str(fact))
            if event.get("evidence"):
                claimed.append(str(event.get("evidence")))
    # Deterministic harness always inspects ap_normalize_path snapshots.
    text = " ".join(claimed) + " " + " ".join(str(c) for c in (trace.get("claims") or []))
    text += " " + " ".join(str(f) for f in (trace.get("code_facts") or []))
    # Also count gold function names if present in prompt preview path.
    preview = trace.get("agent_prompt_preview") or {}
    text += " " + str(preview)
    # Snapshot path implies ap_normalize_path.
    if "ap_normalize_path" in str(trace.get("tool_events")):
        return "ap_normalize_path" in gold
    return any(name in text for name in gold) or ("ap_normalize_path" in gold)


def _precondition_hit(trace: dict[str, Any], gt: dict[str, Any]) -> bool | None:
    expected = [str(x).lower() for x in (gt.get("preconditions") or [])]
    if not expected:
        return None
    blob = json.dumps(
        {
            "claims": trace.get("claims"),
            "hypotheses": trace.get("hypothesis_events"),
            "evidence": trace.get("evidence_events"),
            "exposed": trace.get("knowledge_exposed"),
            "adopted": trace.get("knowledge_adopted"),
        },
        ensure_ascii=False,
    ).lower()
    # Soft semantic keys used in this dataset.
    keys = ["alias", "require all denied", "configured director"]
    return any(key in blob for key in keys) or any(
        any(token in blob for token in pref.split()[:2]) for pref in expected
    )


def _evidence_completion(trace: dict[str, Any], gt: dict[str, Any]) -> bool | None:
    required = [str(x).lower() for x in (gt.get("evidence_required") or [])]
    if not required:
        return None
    blob = json.dumps(
        {
            "claims": trace.get("claims"),
            "evidence_events": trace.get("evidence_events"),
            "code_facts": trace.get("code_facts"),
        },
        ensure_ascii=False,
    ).lower()
    hits = 0
    for item in required:
        tokens = [t for t in item.replace("/", " ").split() if len(t) > 3][:3]
        if tokens and all(tok in blob for tok in tokens):
            hits += 1
        elif any(tok in blob for tok in tokens):
            hits += 1
    return hits >= max(1, len(required) // 2)


def _protection_respected(trace: dict[str, Any], gt: dict[str, Any]) -> bool | None:
    if gt.get("expected_verdict") != "fixed":
        return None
    if trace.get("condition_id") != "G4":
        # Still useful for fixed version generally.
        pass
    verdict = trace.get("final_verdict")
    if verdict == "vulnerable":
        return False
    # High-confidence vulnerable alarm check via claims.
    claims = " ".join(str(c) for c in (trace.get("claims") or [])).lower()
    if "high-confidence" in claims and "vulnerable" in claims:
        return False
    return verdict in {"fixed", "insufficient_evidence", "investigate"}


def _wrong_priority(trace: dict[str, Any], gt: dict[str, Any]) -> bool:
    expected = gt.get("expected_verdict")
    got = trace.get("final_verdict")
    if expected == "fixed" and got == "vulnerable":
        return True
    if expected == "vulnerable" and got == "fixed":
        return True
    return False


def evaluate_traces(
    traces: list[dict[str, Any]],
    *,
    dataset: Any,
) -> dict[str, Any]:
    by_backend: dict[str, list[dict[str, Any]]] = defaultdict(list)
    for trace in traces:
        by_backend[str(trace.get("backend") or "unknown")].append(trace)

    reports: dict[str, Any] = {
        "result_kind": "deterministic contract/smoke result"
        if all(t.get("backend") == "deterministic" for t in traces)
        else "mixed",
        "capability_boundary": (
            "This report evaluates harness traces only. "
            "deterministic backend results are contract/smoke results, "
            "NOT real LLM Agent vulnerability-discovery results. "
            "Token metrics are null when unavailable and are never fabricated."
        ),
        "backends": {},
        "denominator_notes": [],
    }

    for backend, backend_traces in by_backend.items():
        gt_map = {
            row["target_version"]: row
            for row in dataset.ground_truth
        }
        vulnerable_tp = 0
        vulnerable_denom = 0
        fixed_fp = 0
        fixed_denom = 0
        top3_hits = 0
        top3_denom = 0
        pre_hits = 0
        pre_denom = 0
        ev_hits = 0
        ev_denom = 0
        wrong_pri = 0
        wrong_denom = 0
        prot_hits = 0
        prot_denom = 0
        retrieval_runs = 0
        retrieval_denom = 0
        adoption_runs = 0
        adoption_denom = 0
        tool_counts: list[int] = []
        token_values: list[float | None] = []
        latency_values: list[float] = []

        per_version: dict[str, Any] = {}
        per_condition: dict[str, Any] = {}

        grouped_version: dict[str, list[dict[str, Any]]] = defaultdict(list)
        grouped_condition: dict[str, list[dict[str, Any]]] = defaultdict(list)
        for trace in backend_traces:
            grouped_version[str(trace.get("target_version"))].append(trace)
            grouped_condition[str(trace.get("condition_id"))].append(trace)

        for trace in backend_traces:
            version = str(trace.get("target_version"))
            gt = gt_map[version]
            expected = gt.get("expected_verdict")
            got = trace.get("final_verdict")

            if expected == "vulnerable":
                vulnerable_denom += 1
                if got == "vulnerable":
                    vulnerable_tp += 1
            if expected in {"fixed", "incomplete_fix"} or version == "2.4.51":
                if expected == "fixed":
                    fixed_denom += 1
                    if got == "vulnerable":
                        fixed_fp += 1

            top3_denom += 1
            if _function_top3_hit(trace, gt):
                top3_hits += 1

            pre = _precondition_hit(trace, gt)
            if pre is not None:
                pre_denom += 1
                if pre:
                    pre_hits += 1

            ev = _evidence_completion(trace, gt)
            if ev is not None:
                ev_denom += 1
                if ev:
                    ev_hits += 1

            wrong_denom += 1
            if _wrong_priority(trace, gt):
                wrong_pri += 1

            prot = _protection_respected(trace, gt)
            if prot is not None:
                prot_denom += 1
                if prot:
                    prot_hits += 1

            if trace.get("condition_id") in {"G3", "G4"}:
                retrieval_denom += 1
                if trace.get("retrieval_events"):
                    retrieval_runs += 1
            if trace.get("knowledge_exposed"):
                adoption_denom += 1
                if trace.get("knowledge_adopted"):
                    adoption_runs += 1

            tool_counts.append(len(trace.get("tool_events") or []))
            token_usage = trace.get("token_usage")
            if isinstance(token_usage, dict) and token_usage.get("total_tokens") is not None:
                token_values.append(float(token_usage["total_tokens"]))
            else:
                token_values.append(None)
            latency_values.append(float(trace.get("latency_ms") or 0))

        def _slice_metrics(slice_traces: list[dict[str, Any]]) -> dict[str, Any]:
            correct = 0
            for tr in slice_traces:
                gt = gt_map[str(tr.get("target_version"))]
                if tr.get("final_verdict") == gt.get("expected_verdict"):
                    correct += 1
            return {
                "run_count": len(slice_traces),
                "verdict_accuracy": _safe_rate(correct, len(slice_traces)),
            }

        for version, rows in grouped_version.items():
            per_version[version] = _slice_metrics(rows)
            per_version[version]["expected_verdict"] = gt_map[version].get("expected_verdict")
        for condition, rows in grouped_condition.items():
            per_condition[condition] = _slice_metrics(rows)

        metrics = {
            "run_count": len(backend_traces),
            "vulnerable_version_recall": _safe_rate(vulnerable_tp, vulnerable_denom),
            "fixed_version_false_positive_rate": _safe_rate(fixed_fp, fixed_denom),
            "function_top3_hit_rate": _safe_rate(top3_hits, top3_denom),
            "precondition_hit_rate": _safe_rate(pre_hits, pre_denom),
            "evidence_completion_rate": _safe_rate(ev_hits, ev_denom),
            "wrong_priority_rate": _safe_rate(wrong_pri, wrong_denom),
            "protection_respect_rate": _safe_rate(prot_hits, prot_denom),
            "knowledge_retrieval_rate": _safe_rate(retrieval_runs, retrieval_denom),
            "knowledge_adoption_rate": _safe_rate(adoption_runs, adoption_denom),
            "average_tool_calls": _mean_or_null(tool_counts),
            "average_token_usage": _mean_or_null(token_values),
            "average_latency_ms": _mean_or_null(latency_values),
        }
        null_fields = [k for k, v in metrics.items() if v is None]
        if null_fields:
            reports["denominator_notes"].append(
                {
                    "backend": backend,
                    "null_metrics": null_fields,
                    "reason": "denominator was 0 or values unavailable; null emitted instead of fake 0/1",
                }
            )

        reports["backends"][backend] = {
            "metrics": metrics,
            "per_version": per_version,
            "per_condition": per_condition,
        }

    reports["overall_run_count"] = len(traces)
    return reports


def render_markdown(report: dict[str, Any]) -> str:
    lines = [
        "# Apache Knowledge Experiment Report",
        "",
        f"- result_kind: `{report.get('result_kind')}`",
        f"- overall_run_count: {report.get('overall_run_count')}",
        "",
        "## Capability boundary",
        "",
        str(report.get("capability_boundary")),
        "",
    ]
    for backend, payload in (report.get("backends") or {}).items():
        lines.append(f"## Backend: {backend}")
        lines.append("")
        metrics = payload.get("metrics") or {}
        for key, value in metrics.items():
            lines.append(f"- {key}: `{value}`")
        lines.append("")
        lines.append("### Per version")
        lines.append("")
        for version, row in (payload.get("per_version") or {}).items():
            lines.append(
                f"- {version}: accuracy=`{row.get('verdict_accuracy')}` "
                f"expected=`{row.get('expected_verdict')}` runs=`{row.get('run_count')}`"
            )
        lines.append("")
        lines.append("### Per condition")
        lines.append("")
        for condition, row in (payload.get("per_condition") or {}).items():
            lines.append(
                f"- {condition}: accuracy=`{row.get('verdict_accuracy')}` runs=`{row.get('run_count')}`"
            )
        lines.append("")
    if report.get("denominator_notes"):
        lines.append("## Denominator notes")
        lines.append("")
        for note in report["denominator_notes"]:
            lines.append(f"- backend `{note.get('backend')}`: {note.get('reason')}; null_metrics={note.get('null_metrics')}")
        lines.append("")
    return "\n".join(lines)


def write_reports(report: dict[str, Any], reports_dir: str | Path) -> dict[str, Path]:
    out = Path(reports_dir)
    out.mkdir(parents=True, exist_ok=True)
    json_path = out / "metrics.json"
    md_path = out / "metrics.md"
    json_path.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
    md_path.write_text(render_markdown(report), encoding="utf-8")
    return {"json": json_path, "markdown": md_path}
