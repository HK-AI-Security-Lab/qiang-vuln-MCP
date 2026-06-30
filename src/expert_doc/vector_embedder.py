from __future__ import annotations

from typing import Any

from infra.embedding_client import build_embedding_client
from pipeline.contracts import VectorRecord


def _get_value(item: Any, key: str, default: Any = None) -> Any:
    if isinstance(item, dict):
        return item.get(key, default)
    return getattr(item, key, default)


def _is_indexable_text(text: str) -> bool:
    normalized = text.strip().lower()
    if not normalized:
        return False
    if normalized.startswith("source_url:"):
        return False
    if len(normalized) < 20:
        return False
    return True


def embed_chunks(
    chunks: list[Any],
    *,
    vector_dim: int = 8,
    embedding_provider: str = "hash",
    embedding_model: str | None = None,
) -> list[VectorRecord]:
    prepared_items: list[tuple[str, str, dict[str, str]]] = []
    for index, chunk in enumerate(chunks, start=1):
        chunk_id = str(_get_value(chunk, "chunk_id", f"chk-{index:04d}"))
        text = str(_get_value(chunk, "chunk_text", "") or "")
        if not _is_indexable_text(text):
            continue
        metadata = {
            "knowledge_type": str(_get_value(chunk, "knowledge_type", "principle")),
            "doc_id": str(_get_value(chunk, "doc_id", "")),
            "section": str(_get_value(chunk, "section", "")),
        }
        prepared_items.append((chunk_id, text, metadata))

    if not prepared_items:
        return []

    embedder = build_embedding_client(
        embedding_provider,
        model_name=embedding_model,
        vector_dim=vector_dim,
    )
    texts = [text for _, text, _ in prepared_items]
    embedded_vectors = embedder.embed(texts)
    if len(embedded_vectors) != len(prepared_items):
        raise RuntimeError(
            f"Embedding count mismatch: expected {len(prepared_items)}, got {len(embedded_vectors)}"
        )

    vectors: list[VectorRecord] = []
    for idx, ((chunk_id, _text, metadata), embedding) in enumerate(zip(prepared_items, embedded_vectors), start=1):
        payload = dict(metadata)
        payload["embedding_provider"] = embedder.provider
        payload["embedding_model"] = embedder.model_name
        vectors.append(
            VectorRecord(
                vector_id=f"vec-{idx:03d}",
                chunk_id=chunk_id,
                embedding=embedding,
                metadata=payload,
            )
        )
    return vectors

