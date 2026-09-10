from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Mapping


def _cell(value: Any, limit: int = 180) -> str:
    text = str(value).replace("|", "\\|").replace("\n", " ")
    return text if len(text) <= limit else text[: limit - 1] + "…"


def _short_ids(values: list[Any]) -> str:
    return ", ".join(str(value)[:18] for value in values) or "—"


def render(report: Mapping[str, Any]) -> str:
    lines = [
        "# UserIAM 模型逐轮可审计样本",
        "",
        "本文件由真实模型验收报告自动生成。Decision Receipt 是模型声明的结构化决策记录，不是隐藏思维链。",
        "",
        "| Commit | Verdict | Expected | Passed | Steps |",
        "|---|---|---|---:|---:|",
    ]
    for row in report.get("results", []):
        conclusion = row["agent_result"]["conclusion"]
        lines.append(
            "| `{}` | {} | {} | {} | {} |".format(
                str(row["commit"])[:12],
                conclusion["verdict"],
                row["expected_verdict"],
                "yes" if row["passed"] else "no",
                len(row["decision_trace"]["steps"]),
            )
        )
    for row in report.get("results", []):
        trace = row["decision_trace"]
        conclusion = trace["conclusion"]
        contribution = trace["evidence_contribution"]
        lines.extend(
            [
                "",
                "## `{}` → `{}`".format(str(row["commit"])[:12], conclusion["verdict"]),
                "",
                "| # | Tool | Intent | Previous effect | Depends on | Evidence returned | Used in final | Duration ms |",
                "|---:|---|---|---|---|---:|---:|---:|",
            ]
        )
        for step in trace["steps"]:
            receipt = step["decision_receipt"]
            evidence = step["observation"]["evidence"]
            used = sum(bool(item.get("used_in_final_conclusion")) for item in evidence)
            lines.append(
                "| {sequence} | `{tool}` | `{intent}` | `{effect}` | {depends} | {count} | {used} | {duration} |".format(
                    sequence=step["sequence"],
                    tool=receipt["selected_tool"],
                    intent=receipt["intent"],
                    effect=receipt["previous_observation_effect"],
                    depends=_short_ids(receipt["dependent_evidence_ids"]),
                    count=len(evidence),
                    used=used,
                    duration=step["span"]["duration_ms"],
                )
            )
        lines.extend(["", "### 逐轮 Decision Receipt", ""])
        for step in trace["steps"]:
            receipt = step["decision_receipt"]
            evidence = step["observation"]["evidence"]
            lines.extend(
                [
                    "<details>",
                    "<summary>Step {} — {}</summary>".format(
                        step["sequence"], receipt["selected_tool"]
                    ),
                    "",
                    "- Intent: `{}` — {}".format(
                        receipt["intent"], _cell(receipt["intent_detail"])
                    ),
                    "- Expected signal: {}".format(_cell(receipt["expected_signal"])),
                    "- Previous observation effect: `{}`".format(
                        receipt["previous_observation_effect"]
                    ),
                    "- Dependent evidence: {}".format(
                        _short_ids(receipt["dependent_evidence_ids"])
                    ),
                    "- Arguments: `{}`".format(
                        _cell(json.dumps(receipt["arguments"], ensure_ascii=False, sort_keys=True))
                    ),
                    "- Result effect declared for next decision: {}".format(
                        _cell(step["declared_effect_on_next_decision"])
                    ),
                    "- Returned evidence: {}".format(
                        "; ".join(
                            "{}{}".format(
                                str(item.get("evidence_id", ""))[:18],
                                " ✓final" if item.get("used_in_final_conclusion") else "",
                            )
                            for item in evidence
                        )
                        or "—"
                    ),
                    "",
                    "</details>",
                    "",
                ]
            )
        lines.extend(
            [
                "### 结论与证据贡献",
                "",
                "- Verdict: `{}`".format(conclusion["verdict"]),
                "- Rationale: {}".format(_cell(conclusion["rationale"], 1000)),
                "- Retrieved: {}".format(len(contribution["retrieved_evidence_ids"])),
                "- Declared dependencies: {}".format(
                    len(contribution["claimed_dependency_evidence_ids"])
                ),
                "- Cited in final: {}".format(
                    len(contribution["cited_in_final_conclusion_ids"])
                ),
                "- Causal replay: `{}`".format(
                    contribution["causal_contribution"]["status"]
                ),
            ]
        )
    return "\n".join(lines).rstrip() + "\n"


def main() -> None:
    parser = argparse.ArgumentParser(description="Render a readable model decision audit")
    parser.add_argument("--report", type=Path, required=True)
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    report = json.loads(args.report.read_text(encoding="utf-8"))
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(render(report), encoding="utf-8")
    print(args.output)


if __name__ == "__main__":
    main()

