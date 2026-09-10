from __future__ import annotations

import argparse
import json
from pathlib import Path

from experiment.security_useriam import run_single_file_acceptance


def main() -> None:
    parser = argparse.ArgumentParser(description="Run UserIAM Security Code Intelligence acceptance")
    parser.add_argument(
        "--dataset-root",
        type=Path,
        default=Path("tests/fixtures/useriam"),
    )
    parser.add_argument("--output-root", type=Path, required=True)
    args = parser.parse_args()
    print(
        json.dumps(
            run_single_file_acceptance(
                dataset_root=args.dataset_root,
                output_root=args.output_root,
            ),
            ensure_ascii=False,
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
