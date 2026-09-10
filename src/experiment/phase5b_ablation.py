"""Four-arm offline code/document capability ablation for Phase 5b."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from types import MappingProxyType
from typing import Any, Mapping, Sequence

from experiment.framework import Condition, stable_json_hash
from experiment.openharmony_useriam.runner import (
    FIXED_CONFIG,
    HARNESS,
    MODEL,
    PROMPT,
    run_smoke,
)


PHASE5B_SCHEMA_VERSION = "1.0"
PHASE5B_EXPERIMENT_ID = "phase5b-useriam-code-doc-ablation"
PHASE5B_ARMS = MappingProxyType(
    {
        "base": "C0",
        "code_only": "C1",
        "doc_only": "C2",
        "both": "C4",
    }
)
PHASE5B_CONDITIONS = tuple(Condition.by_id(value) for value in PHASE5B_ARMS.values())
RATE_METRICS = (
    "verdict_accuracy",
    "evidence_completion_rate",
    "correct_with_complete_evidence_rate",
    "fixed_negative_false_positive_rate",
)
MINIMUM_BOTH_VS_BASE_COMPLETE_IMPROVEMENT_PP = 15.0
MAXIMUM_BOTH_VS_BASE_FP_REGRESSION_PP = 5.0


def _delta_pp(candidate: Mapping[str, Any], baseline: Mapping[str, Any], name: str) -> float:
    return round(100.0 * (float(candidate[name]) - float(baseline[name])), 6)


def _comparison(candidate: Mapping[str, Any], baseline: Mapping[str, Any]) -> dict[str, Any]:
    return {
        "{}_delta_pp".format(name): _delta_pp(candidate, baseline, name)
        for name in RATE_METRICS
    } | {
        "tool_calls_delta": int(candidate["tool_calls"]) - int(baseline["tool_calls"]),
        "token_usage_delta": int(candidate["token_usage"]) - int(baseline["token_usage"]),
        "latency_ms_delta": int(candidate["latency_ms"]) - int(baseline["latency_ms"]),
    }


def build_phase5b_report(summary: Mapping[str, Any]) -> dict[str, Any]:
    raw_report = summary.get("report")
    if not isinstance(raw_report, Mapping):
        raise ValueError("UserIAM summary is missing its report")
    raw_conditions = raw_report.get("conditions")
    if not isinstance(raw_conditions, Mapping):
        raise ValueError("UserIAM report is missing condition metrics")
    arms: dict[str, Any] = {}
    metrics_by_arm: dict[str, Mapping[str, Any]] = {}
    for arm, condition_id in PHASE5B_ARMS.items():
        metrics = raw_conditions.get(condition_id)
        if not isinstance(metrics, Mapping):
            raise ValueError("UserIAM report is missing condition {}".format(condition_id))
        metrics_by_arm[arm] = metrics
        condition = Condition.by_id(condition_id)
        arms[arm] = {
            "condition_id": condition_id,
            "allowed_tools": list(condition.allowed_tools),
            "routing_mode": condition.routing_mode,
            "metrics": dict(metrics),
        }
    base = metrics_by_arm["base"]
    comparisons = {
        "code_only_vs_base": _comparison(metrics_by_arm["code_only"], base),
        "doc_only_vs_base": _comparison(metrics_by_arm["doc_only"], base),
        "both_vs_base": _comparison(metrics_by_arm["both"], base),
    }
    best_single_complete = max(
        float(metrics_by_arm["code_only"]["correct_with_complete_evidence_rate"]),
        float(metrics_by_arm["doc_only"]["correct_with_complete_evidence_rate"]),
    )
    best_single_accuracy = max(
        float(metrics_by_arm["code_only"]["verdict_accuracy"]),
        float(metrics_by_arm["doc_only"]["verdict_accuracy"]),
    )
    comparisons["both_vs_best_single"] = {
        "correct_with_complete_evidence_delta_pp": round(
            100.0
            * (
                float(metrics_by_arm["both"]["correct_with_complete_evidence_rate"])
                - best_single_complete
            ),
            6,
        ),
        "verdict_accuracy_delta_pp": round(
            100.0
            * (float(metrics_by_arm["both"]["verdict_accuracy"]) - best_single_accuracy),
            6,
        ),
    }
    primary = comparisons["both_vs_base"]
    passed = bool(
        primary["correct_with_complete_evidence_rate_delta_pp"]
        >= MINIMUM_BOTH_VS_BASE_COMPLETE_IMPROVEMENT_PP
        and primary["fixed_negative_false_positive_rate_delta_pp"]
        <= MAXIMUM_BOTH_VS_BASE_FP_REGRESSION_PP
        and comparisons["both_vs_best_single"][
            "correct_with_complete_evidence_delta_pp"
        ]
        >= 0.0
    )
    report: dict[str, Any] = {
        "schema_version": PHASE5B_SCHEMA_VERSION,
        "experiment_id": PHASE5B_EXPERIMENT_ID,
        "dataset_id": "openharmony_useriam_interface_token",
        "design": "four-arm deterministic fixture ablation",
        "case_count": int(raw_report.get("registered_evaluable_case_count", 0)),
        "run_count": int(summary.get("run_count", 0)),
        "repeat_count": FIXED_CONFIG["repeat_count"],
        "controls": {
            "model": dict(MODEL),
            "prompt": dict(PROMPT),
            "harness": dict(HARNESS),
            "budgets": dict(FIXED_CONFIG),
        },
        "snapshots": {
            "source": str(summary.get("source_snapshot_hash", "")),
            "code": str(summary.get("code_snapshot_hash", "")),
            "knowledge": str(summary.get("knowledge_snapshot_hash", "")),
            "traces": str(summary.get("traces_hash", "")),
        },
        "arms": arms,
        "comparisons": comparisons,
        "acceptance": {
            "minimum_both_vs_base_complete_improvement_pp": (
                MINIMUM_BOTH_VS_BASE_COMPLETE_IMPROVEMENT_PP
            ),
            "maximum_both_vs_base_fp_regression_pp": (
                MAXIMUM_BOTH_VS_BASE_FP_REGRESSION_PP
            ),
            "both_not_worse_than_best_single": True,
        },
        "passed": passed,
        "limitations": [
            "deterministic fixture backend; no LLM variance is measured",
            "ten cases cover one OpenHarmony IPC validation vulnerability class",
            "doc_only means base source access plus document tools",
            "both uses the pre-registered gated unified retrieval condition C4",
        ],
    }
    report["report_hash"] = stable_json_hash(report)
    return report


def _markdown(report: Mapping[str, Any]) -> str:
    lines = [
        "# Phase 5b code/document fixture ablation",
        "",
        "- Dataset: `{}`".format(report["dataset_id"]),
        "- Cases: `{}`".format(report["case_count"]),
        "- Runs: `{}`".format(report["run_count"]),
        "- Passed: `{}`".format(report["passed"]),
        "- Report hash: `{}`".format(report["report_hash"]),
        "",
        "| Arm | Verdict accuracy | Evidence completion | Correct + complete | Negative FP | Tool calls |",
        "| --- | ---: | ---: | ---: | ---: | ---: |",
    ]
    for arm in PHASE5B_ARMS:
        metrics = report["arms"][arm]["metrics"]
        lines.append(
            "| {arm} | {accuracy:.3f} | {evidence:.3f} | {complete:.3f} | {fp:.3f} | {tools} |".format(
                arm=arm,
                accuracy=float(metrics["verdict_accuracy"]),
                evidence=float(metrics["evidence_completion_rate"]),
                complete=float(metrics["correct_with_complete_evidence_rate"]),
                fp=float(metrics["fixed_negative_false_positive_rate"]),
                tools=int(metrics["tool_calls"]),
            )
        )
    synergy = report["comparisons"]["both_vs_best_single"]
    primary = report["comparisons"]["both_vs_base"]
    lines.extend(
        [
            "",
            "## Comparisons",
            "",
            "- Both vs base correct + complete: `{}` pp".format(
                primary["correct_with_complete_evidence_rate_delta_pp"]
            ),
            "- Both vs base verdict accuracy: `{}` pp".format(
                primary["verdict_accuracy_delta_pp"]
            ),
            "- Both vs best single correct + complete: `{}` pp".format(
                synergy["correct_with_complete_evidence_delta_pp"]
            ),
            "- Both vs best single verdict accuracy: `{}` pp".format(
                synergy["verdict_accuracy_delta_pp"]
            ),
            "",
            "## Limitations",
            "",
            *["- {}".format(item) for item in report["limitations"]],
        ]
    )
    return "\n".join(lines) + "\n"


def run_phase5b(
    *,
    dataset_root: str | Path,
    output_root: str | Path,
) -> dict[str, Any]:
    output = Path(output_root).resolve()
    raw_output = output / "raw"
    summary = run_smoke(
        dataset_root=dataset_root,
        output_root=raw_output,
        conditions=PHASE5B_CONDITIONS,
    )
    report = build_phase5b_report(summary)
    output.mkdir(parents=True, exist_ok=True)
    json_path = output / "phase5b-report.json"
    markdown_path = output / "phase5b-report.md"
    json_path.write_text(
        json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False)
        + "\n",
        encoding="utf-8",
    )
    markdown_path.write_text(_markdown(report), encoding="utf-8")
    return {
        "report": report,
        "report_json": str(json_path),
        "report_markdown": str(markdown_path),
        "traces_path": summary["traces_path"],
    }


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("dataset", type=Path)
    parser.add_argument("output", type=Path)
    parser.add_argument("--require-pass", action="store_true")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    result = run_phase5b(dataset_root=args.dataset, output_root=args.output)
    print(json.dumps(result["report"], ensure_ascii=False, indent=2, sort_keys=True))
    return 1 if args.require_pass and not result["report"]["passed"] else 0


if __name__ == "__main__":
    raise SystemExit(main())
