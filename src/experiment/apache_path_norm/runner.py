"""Unified runner for Apache knowledge-augmentation experiment."""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any, Iterable

from experiment.apache_path_norm.deterministic_agent import run_deterministic_audit
from experiment.apache_path_norm.evaluate import evaluate_traces, write_reports
from experiment.apache_path_norm.load import (
    ApacheExperimentDataset,
    DatasetError,
    resolve_dataset_root,
)
from experiment.apache_path_norm.schema import CONDITIONS, VERSIONS, validate_trace

PROJECT_ROOT = Path(__file__).resolve().parents[3]


def _parse_csv(value: str, allowed: Iterable[str]) -> list[str]:
    allowed_set = set(allowed)
    items = [part.strip() for part in value.split(",") if part.strip()]
    if not items:
        raise ValueError("empty list")
    unknown = [item for item in items if item not in allowed_set]
    if unknown:
        raise ValueError(f"unsupported values: {unknown}; allowed={sorted(allowed_set)}")
    return items


def _write_jsonl(path: Path, rows: list[dict[str, Any]]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as handle:
        for row in rows:
            handle.write(json.dumps(row, ensure_ascii=False) + "\n")


def run_experiment(
    *,
    dataset_root: str | Path | None = None,
    conditions: list[str] | None = None,
    versions: list[str] | None = None,
    repeats: int = 1,
    backend: str = "deterministic",
    output_root: str | Path | None = None,
    project_root: Path | None = None,
) -> dict[str, Any]:
    root = project_root or PROJECT_ROOT
    ds_root = resolve_dataset_root(root, dataset_root)
    try:
        dataset = ApacheExperimentDataset(ds_root)
    except DatasetError as exc:
        raise SystemExit(f"dataset error: {exc}") from exc

    condition_ids = conditions or list(CONDITIONS)
    version_ids = versions or list(VERSIONS)
    if repeats < 1:
        raise SystemExit("--repeats must be >= 1")
    if backend not in {"deterministic", "llm"}:
        raise SystemExit("--backend must be deterministic|llm")
    if backend == "llm":
        raise SystemExit(
            "LLM backend is not wired in this smoke harness yet. "
            "Use --backend deterministic, then reconnect a real model with the same runner flags."
        )

    out_root = Path(output_root) if output_root else root / ".artifacts" / "legacy" / "apache_knowledge_experiment"
    if not out_root.is_absolute():
        out_root = root / out_root
    traces_dir = out_root / "traces"
    traces_dir.mkdir(parents=True, exist_ok=True)

    traces: list[dict[str, Any]] = []
    errors: list[str] = []
    for version in version_ids:
        try:
            case = dataset.case_by_version(version)
        except DatasetError as exc:
            raise SystemExit(str(exc)) from exc
        for condition_id in condition_ids:
            for repeat_index in range(repeats):
                try:
                    trace = run_deterministic_audit(
                        dataset=dataset,
                        case=case,
                        condition_id=condition_id,
                        repeat_index=repeat_index,
                    )
                    schema_errors = validate_trace(trace)
                    if schema_errors:
                        raise RuntimeError(f"invalid trace: {schema_errors}")
                    traces.append(trace)
                except Exception as exc:  # noqa: BLE001 - surface per-run failures clearly
                    errors.append(f"{version}/{condition_id}/r{repeat_index}: {exc}")

    if errors:
        detail = "\n".join(errors)
        raise SystemExit(f"experiment failed with {len(errors)} run error(s):\n{detail}")

    traces_path = traces_dir / "traces.jsonl"
    _write_jsonl(traces_path, traces)

    report = evaluate_traces(traces, dataset=dataset)
    report_paths = write_reports(report, out_root / "reports")

    summary = {
        "run_count": len(traces),
        "conditions": condition_ids,
        "versions": version_ids,
        "repeats": repeats,
        "backend": backend,
        "traces_path": str(traces_path),
        "report_json": str(report_paths["json"]),
        "report_markdown": str(report_paths["markdown"]),
        "result_kind": "deterministic contract/smoke result",
    }
    summary_path = out_root / "summary.json"
    summary_path.write_text(json.dumps(summary, ensure_ascii=False, indent=2), encoding="utf-8")
    summary["summary_path"] = str(summary_path)
    return summary


def run_smoke(
    *,
    output_root: str | Path | None = None,
    dataset_root: str | Path | None = None,
    project_root: Path | None = None,
) -> dict[str, Any]:
    return run_experiment(
        dataset_root=dataset_root,
        conditions=list(CONDITIONS),
        versions=list(VERSIONS),
        repeats=1,
        backend="deterministic",
        output_root=output_root,
        project_root=project_root,
    )


def build_arg_parser():
    import argparse

    parser = argparse.ArgumentParser(
        description="Run Apache httpd path-normalization knowledge experiment (G0-G4)."
    )
    parser.add_argument("--smoke", action="store_true", help="Run 3 versions x 5 conditions x 1 = 15 traces")
    parser.add_argument("--repeats", type=int, default=1, help="Repeats per version/condition")
    parser.add_argument(
        "--conditions",
        default=",".join(CONDITIONS),
        help="Comma-separated conditions, e.g. G0,G1,G2,G3,G4",
    )
    parser.add_argument(
        "--versions",
        default=",".join(VERSIONS),
        help="Comma-separated versions, e.g. 2.4.49,2.4.50,2.4.51",
    )
    parser.add_argument(
        "--backend",
        default="deterministic",
        choices=["deterministic", "llm"],
        help="Execution backend",
    )
    parser.add_argument(
        "--dataset-root",
        default=str(DEFAULT := "tests/fixtures/legacy/eval/apache_httpd_path_normalization"),
        help=f"Dataset root (default: {DEFAULT})",
    )
    parser.add_argument(
        "--output-root",
        default=".artifacts/legacy/apache_knowledge_experiment",
        help="Output directory for traces and reports",
    )
    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_arg_parser()
    args = parser.parse_args(argv)
    try:
        conditions = _parse_csv(args.conditions, CONDITIONS)
        versions = _parse_csv(args.versions, VERSIONS)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    repeats = 1 if args.smoke else args.repeats
    if args.smoke:
        conditions = list(CONDITIONS)
        versions = list(VERSIONS)
        repeats = 1

    try:
        summary = run_experiment(
            dataset_root=args.dataset_root,
            conditions=conditions,
            versions=versions,
            repeats=repeats,
            backend=args.backend,
            output_root=args.output_root,
            project_root=PROJECT_ROOT,
        )
    except SystemExit as exc:
        print(str(exc), file=sys.stderr)
        return 1

    print(json.dumps(summary, ensure_ascii=False, indent=2))
    expected = len(conditions) * len(versions) * repeats
    if summary["run_count"] != expected:
        print(
            f"error: expected {expected} traces, got {summary['run_count']}",
            file=sys.stderr,
        )
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
