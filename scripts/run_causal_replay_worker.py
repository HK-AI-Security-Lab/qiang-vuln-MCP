from __future__ import annotations

import argparse
import json
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from uuid import uuid4

from causal_replay_worker import (
    CausalReplayWorker,
    DeterministicReplayBackend,
    ReplayJsonlStore,
)


def _seed_demo(store: ReplayJsonlStore) -> None:
    if store.jobs():
        return
    identity = {
        "task_id": "replay-demo",
        "baseline_verdict": "vulnerable",
        "baseline_evidence_ids": ["doc_ev_demo", "code_ev_demo"],
        "variants": ["without_document_evidence", "without_code_evidence"],
    }
    store.append(
        {
            "schema_version": "1.0",
            "job_id": uuid4().hex,
            "job_key": sha256(
                json.dumps(identity, sort_keys=True, separators=(",", ":")).encode("utf-8")
            ).hexdigest(),
            "created_at": datetime.now(timezone.utc).isoformat(),
            "status": "queued",
            **{key: value for key, value in identity.items() if key != "variants"},
            "decision": {
                "schema_version": "1.0",
                "status": "queued",
                "selected_by": "quickstart_demo",
                "variants": identity["variants"],
                "token_budget": 1000,
                "asynchronous": True,
                "checkpoint_sequence": 1,
            },
        }
    )


def main() -> None:
    parser = argparse.ArgumentParser(description="Consume budgeted causal replay JSONL jobs")
    parser.add_argument("--queue", type=Path, required=True)
    parser.add_argument("--backend", choices=("fake",), default="fake")
    parser.add_argument("--max-jobs", type=int, default=1)
    parser.add_argument(
        "--seed-demo",
        action="store_true",
        help="Create one synthetic queued job only when the queue has no jobs.",
    )
    args = parser.parse_args()
    if args.max_jobs < 1:
        parser.error("--max-jobs must be positive")
    store = ReplayJsonlStore(args.queue)
    if args.seed_demo:
        _seed_demo(store)
    worker = CausalReplayWorker(store=store, backend=DeterministicReplayBackend())
    results = worker.run(max_jobs=args.max_jobs)
    print(json.dumps([value.to_dict() for value in results], ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()

