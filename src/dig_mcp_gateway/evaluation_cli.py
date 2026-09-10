"""Command-line entry point for offline analyzer fixture evaluation."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Sequence

from .evaluation import evaluate_fixture_suite


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="dig-analyzer-eval",
        description="Evaluate DIG analyzer adapters against an offline fixture suite.",
    )
    parser.add_argument("suite", type=Path, help="suite.json or its containing directory")
    parser.add_argument(
        "--require-pass",
        action="store_true",
        help="return exit code 1 unless every fixture and metric passes",
    )
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    report = evaluate_fixture_suite(args.suite)
    print(json.dumps(report.to_dict(), ensure_ascii=False, indent=2, sort_keys=True))
    return 1 if args.require_pass and not report.passed else 0


if __name__ == "__main__":
    raise SystemExit(main())
