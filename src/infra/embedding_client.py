from __future__ import annotations

import hashlib
from functools import lru_cache
from typing import Protocol, Sequence


class EmbeddingClient(Protocol):
    provider: str
    model_name: str
    dim: int | None

    def embed(self, texts: Sequence[str]) -> list[list[float]]:
        ...


class HashEmbeddingClient:
    provider = "hash"

    def __init__(self, dim: int = 8) -> None:
        self.dim = max(4, int(dim))
        self.model_name = f"sha256-{self.dim}"

    def embed(self, texts: Sequence[str]) -> list[list[float]]:
        vectors: list[list[float]] = []
        for text in texts:
            digest = hashlib.sha256(str(text).encode("utf-8")).digest()
            vec = [round(digest[i % len(digest)] / 255.0, 6) for i in range(self.dim)]
            vectors.append(vec)
        return vectors


@lru_cache(maxsize=4)
def _load_fastembed_model(model_name: str):
    try:
        from fastembed import TextEmbedding
    except ModuleNotFoundError as exc:  # pragma: no cover - import guard
        raise RuntimeError("FastEmbed is not installed. Install with: python -m pip install fastembed") from exc
    return TextEmbedding(model_name=model_name)


class FastEmbedClient:
    provider = "fastembed"

    def __init__(self, model_name: str = "BAAI/bge-small-en-v1.5") -> None:
        self.model_name = model_name
        self._model = _load_fastembed_model(model_name)
        self.dim: int | None = None

    def embed(self, texts: Sequence[str]) -> list[list[float]]:
        vectors = [list(map(float, vec)) for vec in self._model.embed(list(texts))]
        if vectors and self.dim is None:
            self.dim = len(vectors[0])
        return vectors


def build_embedding_client(
    provider: str = "hash",
    *,
    model_name: str | None = None,
    vector_dim: int = 8,
) -> EmbeddingClient:
    normalized = (provider or "hash").strip().lower()

    if normalized in {"hash", "mock"}:
        return HashEmbeddingClient(dim=vector_dim)

    if normalized in {"fastembed", "real"}:
        return FastEmbedClient(model_name=model_name or "BAAI/bge-small-en-v1.5")

    if normalized == "auto":
        try:
            return FastEmbedClient(model_name=model_name or "BAAI/bge-small-en-v1.5")
        except Exception:
            return HashEmbeddingClient(dim=vector_dim)

    raise ValueError(f"Unsupported embedding provider: {provider}")

