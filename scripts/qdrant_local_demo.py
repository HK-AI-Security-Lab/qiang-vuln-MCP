from __future__ import annotations

import argparse
import hashlib
import json
import math
import random
import statistics
import sys
import time
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from infra.embedding_client import build_embedding_client
from qdrant_client import QdrantClient
from qdrant_client.http import models


def _build_client(db_path: Path, url: str | None = None, api_key: str | None = None) -> QdrantClient:
    if url:
        kwargs: dict[str, Any] = {"url": url}
        if api_key:
            kwargs["api_key"] = api_key
        return QdrantClient(**kwargs)
    return QdrantClient(path=str(db_path))


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    if not path.exists():
        return rows
    for line in path.read_text(encoding="utf-8").splitlines():
        if line.strip():
            rows.append(json.loads(line))
    return rows


def _chunk_map(classified_path: Path) -> dict[str, dict[str, Any]]:
    mapping: dict[str, dict[str, Any]] = {}
    for row in _load_jsonl(classified_path):
        chunk_id = str(row.get("chunk_id", ""))
        if chunk_id:
            mapping[chunk_id] = row
    return mapping


def _stable_point_id(chunk_id: str) -> str:
    return hashlib.md5(chunk_id.encode("utf-8")).hexdigest()


def _fingerprint(vector: list[float], payload: dict[str, Any]) -> str:
    raw = json.dumps({"vector": vector, "payload": payload}, ensure_ascii=False, sort_keys=True)
    return hashlib.sha256(raw.encode("utf-8")).hexdigest()


def _resolve_manifest_path(db_path: Path, collection: str, manifest_path: str | Path | None) -> Path:
    if manifest_path:
        return Path(manifest_path)
    return db_path / "manifests" / f"{collection}.json"


def _load_manifest(path: Path) -> dict[str, str]:
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        return {}


def _save_manifest(path: Path, payload: dict[str, str]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(payload, ensure_ascii=False, indent=2), encoding="utf-8")


def _prepare_points(
    vectors: list[dict[str, Any]],
    classified_path: Path,
) -> tuple[list[models.PointStruct], dict[str, str], int]:
    chunks = _chunk_map(classified_path)
    points: list[models.PointStruct] = []
    fingerprints: dict[str, str] = {}
    vector_size = len(vectors[0]["embedding"])

    for row in vectors:
        chunk_id = str(row.get("chunk_id", ""))
        if not chunk_id:
            continue
        chunk = chunks.get(chunk_id, {})
        metadata = row.get("metadata", {}) or {}
        payload = {
            "chunk_id": chunk_id,
            "knowledge_type": metadata.get("knowledge_type", chunk.get("knowledge_type", "")),
            "doc_id": metadata.get("doc_id", chunk.get("doc_id", "")),
            "section": metadata.get("section", chunk.get("section", "")),
            "chunk_text": chunk.get("chunk_text", ""),
            "embedding_provider": metadata.get("embedding_provider", "hash"),
            "embedding_model": metadata.get("embedding_model", ""),
        }
        point_id = _stable_point_id(chunk_id)
        vec = row["embedding"]
        points.append(models.PointStruct(id=point_id, vector=vec, payload=payload))
        fingerprints[point_id] = _fingerprint(vec, payload)

    return points, fingerprints, vector_size


def index_vectors(
    db_path: Path,
    collection: str,
    rag_path: Path,
    classified_path: Path,
    url: str | None = None,
    api_key: str | None = None,
    recreate: bool = True,
) -> dict[str, Any]:
    client = _build_client(db_path=db_path, url=url, api_key=api_key)
    try:
        vectors = [row for row in _load_jsonl(rag_path) if row.get("embedding")]
        if not vectors:
            raise RuntimeError(f"No vectors found in {rag_path}")

        points, fingerprints, vector_size = _prepare_points(vectors, classified_path=classified_path)
        if recreate and client.collection_exists(collection):
            client.delete_collection(collection)
        if not client.collection_exists(collection):
            client.create_collection(
                collection_name=collection,
                vectors_config=models.VectorParams(size=vector_size, distance=models.Distance.COSINE),
            )

        client.upsert(collection_name=collection, points=points, wait=True)
        _save_manifest(_resolve_manifest_path(db_path, collection, None), fingerprints)
        return {
            "collection": collection,
            "db_path": str(db_path),
            "points_indexed": len(points),
            "vector_size": vector_size,
        }
    finally:
        client.close()


def upsert_vectors_incremental(
    db_path: Path,
    collection: str,
    rag_path: Path,
    classified_path: Path,
    url: str | None = None,
    api_key: str | None = None,
    manifest_path: str | Path | None = None,
) -> dict[str, Any]:
    client = _build_client(db_path=db_path, url=url, api_key=api_key)
    try:
        vectors = [row for row in _load_jsonl(rag_path) if row.get("embedding")]
        if not vectors:
            raise RuntimeError(f"No vectors found in {rag_path}")

        points, new_manifest, vector_size = _prepare_points(vectors, classified_path=classified_path)
        if not client.collection_exists(collection):
            client.create_collection(
                collection_name=collection,
                vectors_config=models.VectorParams(size=vector_size, distance=models.Distance.COSINE),
            )

        manifest_file = _resolve_manifest_path(db_path, collection, manifest_path)
        old_manifest = _load_manifest(manifest_file)

        changed = [point for point in points if old_manifest.get(str(point.id)) != new_manifest.get(str(point.id))]
        deleted_ids = sorted(set(old_manifest.keys()) - set(new_manifest.keys()))

        if changed:
            client.upsert(collection_name=collection, points=changed, wait=True)
        if deleted_ids:
            client.delete(
                collection_name=collection,
                points_selector=models.PointIdsList(points=deleted_ids),
                wait=True,
            )

        _save_manifest(manifest_file, new_manifest)
        return {
            "collection": collection,
            "db_path": str(db_path),
            "manifest_path": str(manifest_file),
            "total_points": len(points),
            "upserted": len(changed),
            "deleted": len(deleted_ids),
            "vector_size": vector_size,
        }
    finally:
        client.close()


def _detect_embedding_context(client: QdrantClient, collection: str) -> tuple[str, str | None, int]:
    points, _ = client.scroll(collection_name=collection, limit=1, with_payload=True, with_vectors=True)
    if not points:
        raise RuntimeError(f"No points in collection '{collection}'")
    first = points[0]
    payload = first.payload or {}
    provider = str(payload.get("embedding_provider") or "hash")
    model_name = payload.get("embedding_model")
    vector_dim = len(first.vector or [])
    return provider, model_name, vector_dim


def query_vectors(
    db_path: Path,
    collection: str,
    query: str,
    top_k: int = 5,
    url: str | None = None,
    api_key: str | None = None,
    embedding_provider: str | None = None,
    embedding_model: str | None = None,
    vector_dim: int | None = None,
) -> dict[str, Any]:
    client = _build_client(db_path=db_path, url=url, api_key=api_key)
    try:
        detected_provider, detected_model, detected_dim = _detect_embedding_context(client, collection)
        provider = embedding_provider or detected_provider
        model_name = embedding_model or detected_model
        dim = vector_dim or detected_dim or 8
        embedder = build_embedding_client(provider, model_name=model_name, vector_dim=dim)
        q = embedder.embed([query])[0]
        response = client.query_points(collection_name=collection, query=q, limit=top_k, with_payload=True)
        items = [
            {
                "score": float(hit.score),
                "chunk_id": hit.payload.get("chunk_id", ""),
                "knowledge_type": hit.payload.get("knowledge_type", ""),
                "doc_id": hit.payload.get("doc_id", ""),
                "section": hit.payload.get("section", ""),
                "chunk_text": hit.payload.get("chunk_text", ""),
                "embedding_provider": hit.payload.get("embedding_provider", ""),
                "embedding_model": hit.payload.get("embedding_model", ""),
            }
            for hit in response.points
        ]
        return {"query": query, "top_k": items}
    finally:
        client.close()


def benchmark_queries(
    db_path: Path,
    collection: str,
    queries: list[str],
    top_k: int = 5,
    rounds: int = 50,
    url: str | None = None,
    api_key: str | None = None,
    embedding_provider: str | None = None,
    embedding_model: str | None = None,
    vector_dim: int | None = None,
) -> dict[str, Any]:
    client = _build_client(db_path=db_path, url=url, api_key=api_key)
    try:
        detected_provider, detected_model, detected_dim = _detect_embedding_context(client, collection)
        provider = embedding_provider or detected_provider
        model_name = embedding_model or detected_model
        dim = vector_dim or detected_dim or 8
        embedder = build_embedding_client(provider, model_name=model_name, vector_dim=dim)
        latencies_ms: list[float] = []

        for _ in range(rounds):
            query = random.choice(queries)
            q = embedder.embed([query])[0]
            start = time.perf_counter()
            client.query_points(collection_name=collection, query=q, limit=top_k, with_payload=False)
            elapsed_ms = (time.perf_counter() - start) * 1000.0
            latencies_ms.append(elapsed_ms)

        latencies_ms_sorted = sorted(latencies_ms)
        p95_index = max(0, min(len(latencies_ms_sorted) - 1, math.ceil(0.95 * len(latencies_ms_sorted)) - 1))
        return {
            "rounds": rounds,
            "avg_ms": round(statistics.mean(latencies_ms), 3),
            "p95_ms": round(latencies_ms_sorted[p95_index], 3),
            "max_ms": round(max(latencies_ms), 3),
        }
    finally:
        client.close()


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Qdrant local demo for RAG vector storage and retrieval.")
    parser.add_argument("--action", choices=["index", "upsert", "query", "bench"], required=True)
    parser.add_argument("--db-path", default=".artifacts/legacy/qdrant_local")
    parser.add_argument("--url", default=None, help="Remote Qdrant URL, e.g. http://127.0.0.1:6333")
    parser.add_argument("--api-key", default=None, help="Remote Qdrant API key when needed")
    parser.add_argument("--collection", default="vuln_knowledge")
    parser.add_argument("--rag-path", default=".artifacts/legacy/demo_web/kb/rag_vectors.jsonl")
    parser.add_argument("--classified-path", default=".artifacts/legacy/demo_web/doc/classified_chunks.jsonl")
    parser.add_argument("--manifest-path", default=None, help="Path to incremental sync manifest json.")
    parser.add_argument("--embedding-provider", default=None, help="hash|fastembed|auto")
    parser.add_argument("--embedding-model", default=None, help="Embedding model name")
    parser.add_argument("--vector-dim", type=int, default=None, help="Override vector dimension for query embedding")
    parser.add_argument("--query", default="how to prevent sql injection with parameterized query")
    parser.add_argument("--top-k", type=int, default=5)
    parser.add_argument("--rounds", type=int, default=50)
    return parser


def main() -> None:
    args = build_parser().parse_args()
    db_path = Path(args.db_path)
    collection = args.collection

    if args.action == "index":
        result = index_vectors(
            db_path=db_path,
            collection=collection,
            rag_path=Path(args.rag_path),
            classified_path=Path(args.classified_path),
            url=args.url,
            api_key=args.api_key,
            recreate=True,
        )
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return

    if args.action == "upsert":
        result = upsert_vectors_incremental(
            db_path=db_path,
            collection=collection,
            rag_path=Path(args.rag_path),
            classified_path=Path(args.classified_path),
            url=args.url,
            api_key=args.api_key,
            manifest_path=args.manifest_path,
        )
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return

    if args.action == "query":
        result = query_vectors(
            db_path=db_path,
            collection=collection,
            query=args.query,
            top_k=args.top_k,
            url=args.url,
            api_key=args.api_key,
            embedding_provider=args.embedding_provider,
            embedding_model=args.embedding_model,
            vector_dim=args.vector_dim,
        )
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return

    # bench
    queries = [
        "how to prevent sql injection",
        "input validation allowlist strategy",
        "prepared statements and parameterized query",
        "case of authentication bypass by sqli",
        "security process for source to sink review",
    ]
    result = benchmark_queries(
        db_path=db_path,
        collection=collection,
        queries=queries,
        top_k=args.top_k,
        rounds=args.rounds,
        url=args.url,
        api_key=args.api_key,
        embedding_provider=args.embedding_provider,
        embedding_model=args.embedding_model,
        vector_dim=args.vector_dim,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()

