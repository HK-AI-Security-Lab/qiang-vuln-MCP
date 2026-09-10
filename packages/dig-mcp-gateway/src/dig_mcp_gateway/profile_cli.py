"""Print a read-only DIG analyzer activation plan for one repository."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Sequence

from .analysis_profiles import (
    AnalysisProfile,
    apply_service_overrides,
    build_execution_plan,
    builtin_profile,
)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("repository", type=Path)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--profile", choices=("full", "small", "medium", "large"))
    source.add_argument("--profile-file", type=Path)
    parser.add_argument(
        "--service",
        action="append",
        default=[],
        metavar="SERVICE=ACTIVATION[:TOPOLOGY]",
        help="Explicit service override; may be supplied more than once.",
    )
    parser.add_argument(
        "--code-runtime",
        choices=("shared", "disposable"),
        default="shared",
    )
    parser.add_argument("--code-tool-budget", type=int, default=12)
    parser.add_argument("--document-tool-budget", type=int, default=8)
    parser.add_argument("--max-files", type=int, default=100_000)
    return parser


def main(argv: Sequence[str] | None = None) -> None:
    args = _parser().parse_args(argv)
    profile = (
        AnalysisProfile.load(args.profile_file)
        if args.profile_file is not None
        else builtin_profile(args.profile or "full")
    )
    profile = apply_service_overrides(profile, args.service)
    plan = build_execution_plan(
        args.repository,
        profile,
        code_query_runtime=args.code_runtime,
        code_tool_budget=args.code_tool_budget,
        document_tool_budget=args.document_tool_budget,
        max_files=args.max_files,
    )
    print(json.dumps(plan.to_dict(), ensure_ascii=False, sort_keys=True, indent=2))


if __name__ == "__main__":
    main()
