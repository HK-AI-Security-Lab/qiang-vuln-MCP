from __future__ import annotations

import argparse
import json
import os
import subprocess
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

# Force UTF-8 stdout on Windows consoles.
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
except (AttributeError, ValueError):
    pass

from eval.evaluate_offline_broker import evaluate_offline_broker


def _print_header(title: str) -> None:
    print(f"\n{'=' * 78}\n{title}\n{'=' * 78}", flush=True)


def _run_pytest(target: str, extra_args: list[str]) -> int:
    if target == "full":
        pytest_targets = ["tests"]
        title = "Step 2/2: Run full pytest suite"
    else:
        pytest_targets = [
            "tests/broker/test_offline_broker.py",
            "tests/eval/test_evaluate_offline_broker.py",
        ]
        title = "Step 2/2: Run broker-focused pytest suite"

    cmd = [
        sys.executable,
        "-u",
        "-m",
        "pytest",
        *pytest_targets,
        "-v",
        "-p",
        "no:cacheprovider",
        *extra_args,
    ]
    _print_header(title)
    print("command:", " ".join(cmd), flush=True)

    env = os.environ.copy()
    env["PYTHONPATH"] = str(SRC_ROOT)
    env["PYTHONUNBUFFERED"] = "1"

    process = subprocess.Popen(
        cmd,
        cwd=str(ROOT),
        env=env,
        stdout=subprocess.PIPE,
        stderr=subprocess.STDOUT,
        text=True,
        encoding="utf-8",
        errors="replace",
        bufsize=1,
    )
    assert process.stdout is not None
    for line in process.stdout:
        print(line.rstrip("\n"), flush=True)

    process.wait()
    return int(process.returncode or 0)


def _run_broker_eval(
    observations_path: Path,
    output_root: Path,
    decision_point_paths: list[Path],
) -> tuple[int, dict]:
    _print_header("Step 1/2: Evaluate offline broker")
    print(f"observations_path: {observations_path}", flush=True)
    print(f"output_root      : {output_root}", flush=True)
    print("decision_points  :", flush=True)
    for path in decision_point_paths:
        print(f"  - {path}", flush=True)

    report = evaluate_offline_broker(
        observations_path=observations_path,
        decision_point_paths=decision_point_paths,
        output_root=output_root,
    )
    print("\nmetrics:", flush=True)
    print(json.dumps(report["metrics"], ensure_ascii=False, indent=2), flush=True)
    print(f"passed: {report['summary']['passed']}", flush=True)

    if not report["summary"]["passed"]:
        print("offline broker evaluation did not meet thresholds.", flush=True)
        return 1, report
    return 0, report


def build_cli() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description=(
            "Run offline broker checks with real-time logs:\n"
            "1) evaluate broker on observations\n"
            "2) run pytest (broker-focused or full suite)"
        )
    )
    parser.add_argument(
        "--observations-path",
        default="tests/fixtures/legacy/eval/broker_observations/observations.jsonl",
    )
    parser.add_argument(
        "--output-root",
        default=".artifacts/legacy/eval_offline_broker",
    )
    parser.add_argument(
        "--decision-point-paths",
        nargs="*",
        default=[
            ".artifacts/legacy/eval_cve_gold/decision_points.jsonl",
            ".artifacts/legacy/eval_cve_holdout/decision_points.jsonl",
        ],
    )
    parser.add_argument(
        "--pytest-target",
        choices=["broker", "full"],
        default="broker",
        help="broker: tests/broker + tests/eval; full: entire tests/",
    )
    parser.add_argument(
        "--skip-eval",
        action="store_true",
        help="Skip step 1 (offline broker evaluation).",
    )
    parser.add_argument(
        "--skip-tests",
        action="store_true",
        help="Skip step 2 (pytest).",
    )
    parser.add_argument(
        "--pytest-extra-args",
        nargs=argparse.REMAINDER,
        default=[],
        help="Extra args passed to pytest. Example: --pytest-extra-args -k underflow",
    )
    return parser


def main() -> None:
    args = build_cli().parse_args()
    start = time.time()
    exit_code = 0

    observations_path = Path(args.observations_path)
    output_root = Path(args.output_root)
    decision_point_paths = [Path(item) for item in args.decision_point_paths]

    if not args.skip_eval:
        eval_code, _report = _run_broker_eval(
            observations_path=observations_path,
            output_root=output_root,
            decision_point_paths=decision_point_paths,
        )
        if eval_code != 0:
            sys.exit(eval_code)
    else:
        _print_header("Step 1/2: Evaluate offline broker")
        print("skipped", flush=True)

    if not args.skip_tests:
        exit_code = _run_pytest(args.pytest_target, args.pytest_extra_args)
        if exit_code != 0:
            print(f"pytest failed with exit code {exit_code}", flush=True)
            sys.exit(exit_code)
    else:
        _print_header("Step 2/2: Run pytest")
        print("skipped", flush=True)

    _print_header("All checks completed")
    print(f"elapsed_seconds: {time.time() - start:.2f}", flush=True)
    print("status: success", flush=True)


if __name__ == "__main__":
    main()
