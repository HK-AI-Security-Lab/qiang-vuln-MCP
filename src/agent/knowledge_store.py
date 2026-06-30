from __future__ import annotations

import json
import math
from pathlib import Path
from typing import Any

import yaml

from infra.embedding_client import build_embedding_client


def _load_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if line:
            try:
                rows.append(json.loads(line))
            except json.JSONDecodeError:
                continue
    return rows


def _load_rules(path: Path) -> list[dict[str, Any]]:
    if not path.exists() or not path.read_text(encoding="utf-8").strip():
        return []
    try:
        data = yaml.safe_load(path.read_text(encoding="utf-8"))
    except yaml.YAMLError:
        return []
    if data is None:
        return []
    if isinstance(data, dict):
        return [data]
    return [r for r in data if isinstance(r, dict)]


def _cosine(a: list[float], b: list[float]) -> float:
    if not a or not b or len(a) != len(b):
        return -1.0
    dot = sum(x * y for x, y in zip(a, b))
    na = math.sqrt(sum(x * x for x in a))
    nb = math.sqrt(sum(y * y for y in b))
    if na == 0 or nb == 0:
        return -1.0
    return dot / (na * nb)


def _match(haystack: str, keyword: str | None) -> bool:
    if not keyword:
        return True
    return keyword.lower() in haystack.lower()


class KnowledgeStore:
    """Read-only retrieval over the three offline knowledge bases.

    Layout (produced by run_offline_pipeline):
        output_root/kb/rules.yaml
        output_root/kb/case_cards.jsonl
        output_root/kb/rag_vectors.jsonl
        output_root/doc/classified_chunks.jsonl
    """

    def __init__(self, output_root: str | Path) -> None:
        root = Path(output_root)
        self.output_root = root
        self.rules = _load_rules(root / "kb" / "rules.yaml")
        self.cases = _load_jsonl(root / "kb" / "case_cards.jsonl")
        self.vectors = _load_jsonl(root / "kb" / "rag_vectors.jsonl")
        chunks = _load_jsonl(root / "doc" / "classified_chunks.jsonl")
        self.chunk_text: dict[str, str] = {
            str(c.get("chunk_id", "")): str(c.get("chunk_text", "") or "") for c in chunks
        }
        self._embedding_provider, self._embedding_model, self._vector_dim = self._detect_embedding()

    def _detect_embedding(self) -> tuple[str, str | None, int]:
        for v in self.vectors:
            emb = v.get("embedding") or []
            if emb:
                meta = v.get("metadata", {}) or {}
                provider = str(meta.get("embedding_provider", "hash"))
                model = meta.get("embedding_model")
                return provider, model, len(emb)
        return "hash", None, 8

    def stats(self) -> dict[str, Any]:
        return {
            "rules": len(self.rules),
            "cases": len(self.cases),
            "vectors": len(self.vectors),
            "chunks": len(self.chunk_text),
            "embedding_provider": self._embedding_provider,
            "embedding_model": self._embedding_model,
            "vector_dim": self._vector_dim,
        }

    def is_empty(self) -> bool:
        return not (self.rules or self.cases or self.vectors)

    def query_rules(self, keyword: str | None = None, top_k: int = 5) -> list[dict[str, Any]]:
        matched = [
            r
            for r in self.rules
            if _match(str(r.get("title", "")) + " " + str(r.get("description", "")) + " " + str(r.get("condition", "")), keyword)
        ]
        return matched[:top_k]

    def query_cases(self, keyword: str | None = None, top_k: int = 5) -> list[dict[str, Any]]:
        matched = [
            c
            for c in self.cases
            if _match(
                str(c.get("root_cause", ""))
                + " " + str(c.get("trigger_condition", ""))
                + " " + str(c.get("fix", ""))
                + " " + str(c.get("source_text", "")),
                keyword,
            )
        ]
        return matched[:top_k]

    def query_rag(self, text: str, top_k: int = 5) -> list[dict[str, Any]]:
        searchable = [v for v in self.vectors if v.get("embedding")]
        if not searchable:
            return []
        embedder = build_embedding_client(
            self._embedding_provider,
            model_name=self._embedding_model,
            vector_dim=self._vector_dim,
        )
        query_vec = embedder.embed([text])[0]
        scored: list[tuple[float, dict[str, Any]]] = []
        for v in searchable:
            score = _cosine(query_vec, v.get("embedding", []))
            chunk_id = str(v.get("chunk_id", ""))
            enriched = dict(v)
            enriched["score"] = score
            enriched["chunk_text"] = self.chunk_text.get(chunk_id, "")
            scored.append((score, enriched))
        scored.sort(key=lambda x: x[0], reverse=True)
        return [item for _, item in scored[:top_k]]


__all__ = ["KnowledgeStore"]
