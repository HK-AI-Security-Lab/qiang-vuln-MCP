from __future__ import annotations

import argparse
import json
from pathlib import Path

from experiment.security_useriam.full_repo import run_full_repository_acceptance


def main() -> None:
    parser = argparse.ArgumentParser(description="Run the full UserIAM patch-pair acceptance")
    parser.add_argument("--repository-root", type=Path, required=True)
    parser.add_argument(
        "--knowledge-root",
        type=Path,
        default=Path("tests/fixtures/useriam/knowledge_visible"),
    )
    parser.add_argument("--output-root", type=Path, required=True)
    parser.add_argument(
        "--api-model",
        help="Optional API model; omit for deterministic infrastructure acceptance.",
    )
    parser.add_argument(
        "--report-name",
        help="Optional report filename under output-root; useful for preserving prior runs.",
    )
    parser.add_argument(
        "--api-mode",
        choices=("responses", "chat_completions"),
        default="responses",
        help="API tool-calling transport; use chat_completions for third-party compatible endpoints.",
    )
    args = parser.parse_args()
    report = run_full_repository_acceptance(
        repository_root=args.repository_root,
        knowledge_root=args.knowledge_root,
        output_root=args.output_root,
        api_model=args.api_model,
        api_mode=args.api_mode,
        report_name=args.report_name,
    )
    print(
        json.dumps(
            {
                "passed": report["passed"],
                "case_count": report["case_count"],
                "results": [
                    {
                        "commit": row["commit"],
                        "actual": row["agent_result"]["conclusion"]["verdict"],
                        "expected": row["expected_verdict"],
                        "passed": row["passed"],
                    }
                    for row in report["results"]
                ],
            },
            ensure_ascii=False,
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
