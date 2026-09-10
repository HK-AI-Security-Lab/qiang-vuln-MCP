from __future__ import annotations

import argparse
import json
from pathlib import Path

from qdrant_local_demo import upsert_vectors_incremental
from run_pipeline_entry import run_entry


def build_cli() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run the stopped legacy card/RAG + Qdrant pipeline explicitly.")
    parser.add_argument("--enable-legacy-cards", action="store_true")
    parser.add_argument("--mode", choices=["a1", "a2", "both"], default="both")
    parser.add_argument("--fragments-path", default=None)
    parser.add_argument("--docs-path", default=None)
    parser.add_argument("--output-root", required=True)
    parser.add_argument("--embedding-provider", default="fastembed", help="hash|fastembed|auto")
    parser.add_argument("--embedding-model", default="BAAI/bge-small-en-v1.5")
    parser.add_argument("--vector-dim", type=int, default=8)

    parser.add_argument("--db-path", default=".artifacts/legacy/qdrant_local")
    parser.add_argument("--collection", default="vuln_knowledge_demo")
    parser.add_argument("--manifest-path", default=None)
    parser.add_argument("--url", default=None)
    parser.add_argument("--api-key", default=None)
    return parser


def main() -> None:
    parser = build_cli()
    args = parser.parse_args()
    if not args.enable_legacy_cards:
        parser.error("legacy card/RAG pipeline is stopped; pass --enable-legacy-cards explicitly")
    pipeline_result = run_entry(
        mode=args.mode,
        fragments_path=args.fragments_path,
        docs_path=args.docs_path,
        output_root=args.output_root,
        embedding_provider=args.embedding_provider,
        embedding_model=args.embedding_model,
        vector_dim=args.vector_dim,
    )

    rag_path = Path(pipeline_result["outputs"]["rag_vectors"])
    classified_path = Path(pipeline_result["outputs"]["classified_chunks"])
    db_result = upsert_vectors_incremental(
        db_path=Path(args.db_path),
        collection=args.collection,
        rag_path=rag_path,
        classified_path=classified_path,
        url=args.url,
        api_key=args.api_key,
        manifest_path=args.manifest_path,
    )

    print(
        json.dumps(
            {"pipeline": pipeline_result, "qdrant_incremental": db_result},
            ensure_ascii=False,
            indent=2,
        )
    )


if __name__ == "__main__":
    main()

