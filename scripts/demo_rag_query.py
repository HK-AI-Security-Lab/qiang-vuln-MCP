from __future__ import annotations

import argparse
import json
import math
import sys
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from infra.embedding_client import build_embedding_client


def cosine(a: list[float], b: list[float]) -> float:
    if not a or not b or len(a) != len(b):
        return -1.0
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0 or nb == 0:
        return -1.0
    return dot / (na * nb)


def load_vectors(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        row = json.loads(line)
        if row.get("embedding"):
            rows.append(row)
    return rows


def main() -> None:
    parser = argparse.ArgumentParser(description="Demo RAG retrieval on generated vector store.")
    parser.add_argument("--query", required=True, help="Natural language query")
    parser.add_argument(
        "--rag-path",
        default=".artifacts/legacy/demo_web/kb/rag_vectors.jsonl",
        help="Path to rag_vectors.jsonl",
    )
    parser.add_argument("--top-k", type=int, default=5, help="Top-k results")
    parser.add_argument("--embedding-provider", default=None, help="hash|fastembed|auto")
    parser.add_argument("--embedding-model", default=None, help="Embedding model name")
    args = parser.parse_args()

    rag_path = Path(args.rag_path)
    rows = load_vectors(rag_path)
    if not rows:
        raise RuntimeError(f"No vectors found in {rag_path}")

    metadata = rows[0].get("metadata", {})
    provider = args.embedding_provider or metadata.get("embedding_provider") or "hash"
    model_name = args.embedding_model or metadata.get("embedding_model")
    dim = len(rows[0].get("embedding", [])) or 8
    embedder = build_embedding_client(provider, model_name=model_name, vector_dim=dim)
    q = embedder.embed([args.query])[0]

    ranked = sorted(
        (
            {
                "score": cosine(q, row["embedding"]),
                "chunk_id": row.get("chunk_id"),
                "knowledge_type": row.get("metadata", {}).get("knowledge_type", ""),
                "doc_id": row.get("metadata", {}).get("doc_id", ""),
                "section": row.get("metadata", {}).get("section", ""),
                "embedding_provider": row.get("metadata", {}).get("embedding_provider", ""),
            }
            for row in rows
        ),
        key=lambda x: x["score"],
        reverse=True,
    )

    print(json.dumps({"query": args.query, "top_k": ranked[: args.top_k]}, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()

