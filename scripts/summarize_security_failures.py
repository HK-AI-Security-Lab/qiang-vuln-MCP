from __future__ import annotations

import argparse
import json
from pathlib import Path

from execution_audit import render_failure_summary_markdown, summarize_event_journals


def _paths(journals: list[Path], roots: list[Path]) -> list[Path]:
    found = {path.resolve() for path in journals}
    for root in roots:
        found.update(path.resolve() for path in root.rglob("*.jsonl"))
    return sorted(found, key=str)


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Summarize deterministic failure attribution and realtime audit signals"
    )
    parser.add_argument("--journal", type=Path, action="append", default=[])
    parser.add_argument("--root", type=Path, action="append", default=[])
    parser.add_argument("--output", type=Path, required=True)
    parser.add_argument("--markdown", type=Path)
    args = parser.parse_args()
    paths = _paths(args.journal, args.root)
    if not paths:
        parser.error("provide at least one existing --journal or --root containing JSONL")
    summary = summarize_event_journals(paths)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(
        json.dumps(summary, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
        encoding="utf-8",
    )
    if args.markdown is not None:
        args.markdown.parent.mkdir(parents=True, exist_ok=True)
        args.markdown.write_text(render_failure_summary_markdown(summary), encoding="utf-8")
    print(args.output)


if __name__ == "__main__":
    main()
