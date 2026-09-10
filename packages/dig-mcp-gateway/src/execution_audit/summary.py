"""Offline aggregation for realtime audit findings and historical failures."""

from __future__ import annotations

from collections import Counter, defaultdict
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping

from .analysis import ANALYSIS_SCHEMA_VERSION, FailureAttribution, classify_failure_event
from .journal import read_event_journal, verify_event_journal


def _attribution_from_payload(payload: Mapping[str, Any]) -> FailureAttribution | None:
    try:
        return FailureAttribution(
            category=str(payload["category"]),
            component=str(payload["component"]),
            code=str(payload["code"]),
            summary=str(payload["summary"]),
            confidence=str(payload["confidence"]),
            retryable=payload.get("retryable"),
            rule_id=str(payload["rule_id"]),
            source_event_ids=tuple(str(value) for value in payload.get("source_event_ids", [])),
            execution_ids=tuple(str(value) for value in payload.get("execution_ids", [])),
        )
    except (KeyError, TypeError, ValueError):
        return None


def summarize_event_journals(paths: Iterable[str | Path]) -> dict[str, Any]:
    resolved = sorted({Path(path).resolve() for path in paths}, key=str)
    category_counts: Counter[str] = Counter()
    component_counts: Counter[str] = Counter()
    code_counts: Counter[str] = Counter()
    signal_counts: Counter[str] = Counter()
    daily: dict[str, Counter[str]] = defaultdict(Counter)
    examples: list[dict[str, Any]] = []
    journal_rows: list[dict[str, Any]] = []
    total_events = 0
    total_runs = 0
    failed_runs = 0

    for path in resolved:
        valid = verify_event_journal(path)
        row = {"path": str(path), "valid": valid, "event_count": 0}
        journal_rows.append(row)
        if not valid:
            continue
        events = read_event_journal(path)
        row["event_count"] = len(events)
        row["task_ids"] = sorted(
            {str(event.get("task_id", "")) for event in events if event.get("task_id")}
        )
        row["trace_ids"] = sorted(
            {str(event.get("trace_id", "")) for event in events if event.get("trace_id")}
        )
        total_events += len(events)
        total_runs += sum(event.get("event_type") == "agent.run.started" for event in events)
        failed_runs += sum(event.get("event_type") == "agent.run.failed" for event in events)

        existing: dict[str, FailureAttribution] = {}
        for event in events:
            if event.get("event_type") == "analysis.failure.classified":
                attribution = _attribution_from_payload(
                    event.get("payload") if isinstance(event.get("payload"), Mapping) else {}
                )
                if attribution is not None:
                    for source_id in attribution.source_event_ids:
                        existing[source_id] = attribution

        attributions: list[tuple[FailureAttribution, str]] = []
        consumed: set[tuple[str, str]] = set()
        recent_root_failure: dict[str, str] = {}
        for event in events:
            event_type = str(event.get("event_type", ""))
            trace_id = str(event.get("trace_id", ""))
            execution = event.get("execution")
            component = (
                str(execution.get("component", ""))
                if isinstance(execution, Mapping)
                else ""
            )
            if event_type == "agent.run.started" or (
                event_type.endswith(".started") and event_type != "agent.run.started"
            ):
                recent_root_failure.pop(trace_id, None)
            if component in {"model", "mcp_tool", "external_command"} and (
                event_type.endswith(".failed")
                or (isinstance(execution, Mapping) and execution.get("status") == "error")
            ):
                recent_root_failure[trace_id] = str(event.get("event_id", ""))
            if event_type == "agent.run.failed" and recent_root_failure.get(trace_id):
                recent_root_failure.pop(trace_id, None)
                continue
            event_id = str(event.get("event_id", ""))
            attribution = existing.get(event_id) or classify_failure_event(event)
            if attribution is None:
                continue
            identity = (attribution.rule_id, attribution.source_event_ids[0] if attribution.source_event_ids else event_id)
            if identity in consumed:
                continue
            consumed.add(identity)
            attributions.append((attribution, str(event.get("recorded_at", ""))[:10]))

        for attribution, day in attributions:
            category_counts[attribution.category] += 1
            component_counts[attribution.component] += 1
            code_counts[attribution.code] += 1
            if day:
                daily[day][attribution.category] += 1
            if len(examples) < 20:
                examples.append({"journal": str(path), **attribution.to_dict()})
        for event in events:
            if event.get("event_type") != "analysis.signal.detected":
                continue
            payload = event.get("payload")
            if isinstance(payload, Mapping):
                signal_counts[str(payload.get("signal_type", "unknown"))] += 1

    return {
        "schema_version": ANALYSIS_SCHEMA_VERSION,
        "generated_at": datetime.now(timezone.utc).isoformat(),
        "journal_count": len(resolved),
        "valid_journal_count": sum(bool(row["valid"]) for row in journal_rows),
        "invalid_journal_count": sum(not bool(row["valid"]) for row in journal_rows),
        "event_count": total_events,
        "run_count": total_runs,
        "failed_run_count": failed_runs,
        "failure_count": sum(category_counts.values()),
        "failures_by_category": dict(sorted(category_counts.items())),
        "failures_by_component": dict(sorted(component_counts.items())),
        "failures_by_code": dict(sorted(code_counts.items())),
        "signals_by_type": dict(sorted(signal_counts.items())),
        "failures_by_day": {
            day: dict(sorted(counts.items())) for day, counts in sorted(daily.items())
        },
        "examples": examples,
        "journals": journal_rows,
    }


def render_failure_summary_markdown(summary: Mapping[str, Any]) -> str:
    lines = [
        "# Security Agent 失败与实时信号汇总",
        "",
        "本报告由确定性规则离线生成，不调用模型，也不把相关性信号描述为因果证明。",
        "",
        "- Journals: {}/{} valid".format(
            summary.get("valid_journal_count", 0), summary.get("journal_count", 0)
        ),
        "- Events: {}".format(summary.get("event_count", 0)),
        "- Agent runs: {} (failed: {})".format(
            summary.get("run_count", 0), summary.get("failed_run_count", 0)
        ),
        "- Classified failures: {}".format(summary.get("failure_count", 0)),
        "",
        "## 失败类别",
        "",
        "| Category | Count |",
        "|---|---:|",
    ]
    for category, count in summary.get("failures_by_category", {}).items():
        lines.append("| `{}` | {} |".format(category, count))
    if not summary.get("failures_by_category"):
        lines.append("| — | 0 |")
    lines.extend(["", "## 实时信号", "", "| Signal | Count |", "|---|---:|"])
    for signal, count in summary.get("signals_by_type", {}).items():
        lines.append("| `{}` | {} |".format(signal, count))
    if not summary.get("signals_by_type"):
        lines.append("| — | 0 |")
    lines.extend(["", "## 示例", ""])
    for example in summary.get("examples", [])[:10]:
        lines.append(
            "- `{category}` / `{code}` / `{component}`: {summary}".format(**example)
        )
    if not summary.get("examples"):
        lines.append("- 没有分类失败。")
    return "\n".join(lines).rstrip() + "\n"
