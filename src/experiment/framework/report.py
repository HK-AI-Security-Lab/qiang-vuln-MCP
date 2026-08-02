"""Deterministic JSON and Markdown report persistence."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping


def _markdown(report: Mapping[str, Any]) -> str:
    lines = [
        "# Offline experiment report",
        "",
        "- Primary comparison: `{}`".format(report["primary_comparison"]),
        "- Pre-registration pass: `{}`".format(report["pre_registration_pass"]),
        "- Registered evaluable cases: `{}`".format(report["registered_evaluable_case_count"]),
        "",
        "## Condition metrics",
        "",
        "| Condition | Correct + evidence | Verdict accuracy | Evidence completion | FP rate |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    for condition_id, metric in sorted(report.get("conditions", {}).items()):
        lines.append(
            "| {condition} | {complete:.3f} | {accuracy:.3f} | {evidence:.3f} | {fp:.3f} |".format(
                condition=condition_id,
                complete=float(metric["correct_with_complete_evidence_rate"]),
                accuracy=float(metric["verdict_accuracy"]),
                evidence=float(metric["evidence_completion_rate"]),
                fp=float(metric["fixed_negative_false_positive_rate"]),
            )
        )
    primary = report.get("primary_result")
    if primary is not None:
        lines.extend(
            [
                "",
                "## Primary result",
                "",
                "- Correct + complete evidence delta: `{}` pp".format(
                    primary["correct_with_complete_evidence_delta_pp"]
                ),
                "- Fixed/negative false-positive delta: `{}` pp".format(
                    primary["fixed_negative_false_positive_delta_pp"]
                ),
            ]
        )
    router_effect = report.get("router_effect")
    if router_effect is not None:
        lines.extend(
            [
                "",
                "## Router effect",
                "",
                "- Comparison: `{}`".format(router_effect["comparison"]),
                "- Knowledge recall @k delta: `{}` pp".format(
                    router_effect["knowledge_recall_at_k_delta_pp"]
                ),
                "- Correct knowledge adoption delta: `{}` pp".format(
                    router_effect["correct_knowledge_adoption_delta_pp"]
                ),
                "- Correct + complete evidence delta: `{}` pp".format(
                    router_effect["correct_with_complete_evidence_delta_pp"]
                ),
            ]
        )
    return "\n".join(lines) + "\n"


def write_report(report: Mapping[str, Any], output_root: str | Path) -> dict[str, Path]:
    """Write report artifacts without wall-clock fields or nondeterministic order."""

    root = Path(output_root)
    root.mkdir(parents=True, exist_ok=True)
    json_path = root / "report.json"
    markdown_path = root / "report.md"
    json_path.write_text(
        json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True, allow_nan=False) + "\n",
        encoding="utf-8",
    )
    markdown_path.write_text(_markdown(report), encoding="utf-8")
    return {"json": json_path, "markdown": markdown_path}
