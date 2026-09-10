from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from types import SimpleNamespace
from typing import Literal

ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from pipeline.run_offline_pipeline import run_offline_pipeline


def run_entry(
    mode: Literal["a1", "a2", "both"],
    fragments_path: str | None,
    docs_path: str | None,
    output_root: str,
    embedding_provider: str = "hash",
    embedding_model: str | None = None,
    vector_dim: int = 8,
) -> dict:
    if mode == "a1" and not fragments_path:
        raise ValueError("A1 mode requires --fragments-path")
    if mode == "a2" and not docs_path:
        raise ValueError("A2 mode requires --docs-path")
    if mode == "both" and (not fragments_path or not docs_path):
        raise ValueError("both mode requires --fragments-path and --docs-path")

    return run_offline_pipeline(
        config=SimpleNamespace(
            fragments_path=fragments_path,
            docs_path=docs_path,
            output_root=output_root,
            embedding_provider=embedding_provider,
            embedding_model=embedding_model,
            vector_dim=vector_dim,
        ),
        mode=mode,
    )


def build_cli() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run the stopped legacy card/RAG pipeline explicitly.")
    parser.add_argument("--enable-legacy-cards", action="store_true")
    parser.add_argument("--mode", choices=["a1", "a2", "both"], default="both")
    parser.add_argument("--fragments-path", default=None)
    parser.add_argument("--docs-path", default=None)
    parser.add_argument("--output-root", required=True)
    parser.add_argument("--embedding-provider", default="hash", help="hash|fastembed|auto")
    parser.add_argument("--embedding-model", default=None, help="Embedding model name")
    parser.add_argument("--vector-dim", type=int, default=8, help="Vector dimension for hash provider")
    return parser


def main() -> None:
    parser = build_cli()
    args = parser.parse_args()
    if not args.enable_legacy_cards:
        parser.error("legacy card/RAG pipeline is stopped; pass --enable-legacy-cards explicitly")
    result = run_entry(
        mode=args.mode,
        fragments_path=args.fragments_path,
        docs_path=args.docs_path,
        output_root=args.output_root,
        embedding_provider=args.embedding_provider,
        embedding_model=args.embedding_model,
        vector_dim=args.vector_dim,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
