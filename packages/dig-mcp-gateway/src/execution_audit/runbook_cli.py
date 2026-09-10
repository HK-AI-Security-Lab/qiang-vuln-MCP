"""Command-line management for the operational Runbook registry."""

from __future__ import annotations

import argparse
import json
from pathlib import Path
from typing import Any, Sequence

from .runbooks import Model2VecHdbscanClusterer, RUNBOOK_STATES, RunbookRegistry


def _print(value: Any) -> None:
    print(json.dumps(value, ensure_ascii=False, indent=2, sort_keys=True))


def _journals(args: argparse.Namespace) -> tuple[Path, ...]:
    paths = {Path(value).resolve() for value in args.journal}
    for root in args.root:
        root_path = Path(root).resolve()
        if root_path.is_dir():
            paths.update(root_path.rglob("*.jsonl"))
    store = Path(args.store).resolve()
    return tuple(sorted(path for path in paths if path.resolve() != store))


def _build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--store",
        type=Path,
        required=True,
        help="Append-only Runbook JSONL registry.",
    )
    commands = parser.add_subparsers(dest="command", required=True)

    ingest = commands.add_parser("ingest", help="Ingest durable execution journals.")
    ingest.add_argument("--journal", type=Path, action="append", default=[])
    ingest.add_argument("--root", type=Path, action="append", default=[])

    listing = commands.add_parser("list", help="List Runbooks.")
    listing.add_argument("--state", choices=RUNBOOK_STATES, action="append")
    listing.add_argument(
        "--semantic-clusters",
        action="store_true",
        help="Suggest candidate clusters with optional Model2Vec/HDBSCAN extras.",
    )
    listing.add_argument("--model", default="minishlab/potion-multilingual-128M")
    listing.add_argument("--min-cluster-size", type=int, default=3)

    commands.add_parser("evaluate", help="Evaluate lifecycle thresholds and expiry.")

    show = commands.add_parser("show", help="Show one Runbook.")
    show.add_argument("runbook_id")

    draft = commands.add_parser("draft", help="Review recovery actions for a candidate.")
    draft.add_argument("runbook_id")
    draft.add_argument("--title", required=True)
    draft.add_argument("--action", action="append", required=True)
    draft.add_argument("--forbidden", action="append", default=[])
    draft.add_argument("--actor", required=True)
    draft.add_argument("--reason", required=True)
    draft.add_argument("--expires-at", default="")

    transition = commands.add_parser("transition", help="Advance or retire a Runbook.")
    transition.add_argument("runbook_id")
    transition.add_argument("--to", choices=("verified", "active", "retired"), required=True)
    transition.add_argument("--actor", required=True)
    transition.add_argument("--reason", required=True)

    outcome = commands.add_parser("outcome", help="Record a recovery result.")
    outcome.add_argument("runbook_id")
    status = outcome.add_mutually_exclusive_group(required=True)
    status.add_argument("--success", action="store_true")
    status.add_argument("--failure", action="store_true")
    outcome.add_argument("--trace-id", required=True)
    outcome.add_argument("--event-id", default="")
    outcome.add_argument("--actor", default="harness")
    outcome.add_argument("--notes", default="")

    return parser


def main(argv: Sequence[str] | None = None) -> None:
    args = _build_parser().parse_args(argv)
    registry = RunbookRegistry(args.store)

    if args.command == "ingest":
        paths = _journals(args)
        if not paths:
            raise SystemExit("ingest requires at least one --journal or --root")
        _print({"journals": [str(path) for path in paths], **registry.ingest_journals(paths)})
        return

    if args.command == "list":
        records = registry.list(states=args.state)
        values = [record.to_dict() for record in records]
        if args.semantic_clusters:
            candidates = [record for record in records if record.state == "candidate"]
            labels = Model2VecHdbscanClusterer(
                model_name=args.model,
                min_cluster_size=args.min_cluster_size,
            ).cluster(candidates)
            for value in values:
                if value["runbook_id"] in labels:
                    value["suggested_semantic_cluster"] = labels[value["runbook_id"]]
        _print(values)
        return

    if args.command == "evaluate":
        _print([record.to_dict() for record in registry.evaluate_all()])
        return

    if args.command == "show":
        _print(registry.get(args.runbook_id).to_dict())
        return

    if args.command == "draft":
        record = registry.update_draft(
            args.runbook_id,
            title=args.title,
            recommended_actions=args.action,
            forbidden_actions=args.forbidden,
            actor=args.actor,
            reason=args.reason,
            expires_at=args.expires_at,
        )
    elif args.command == "transition":
        record = registry.transition(
            args.runbook_id,
            args.to,
            actor=args.actor,
            reason=args.reason,
        )
    elif args.command == "outcome":
        record = registry.record_recovery(
            args.runbook_id,
            success=args.success,
            trace_id=args.trace_id,
            source_event_id=args.event_id,
            actor=args.actor,
            notes=args.notes,
        )
    else:
        raise AssertionError("unhandled command")
    _print(record.to_dict())


if __name__ == "__main__":
    main()
