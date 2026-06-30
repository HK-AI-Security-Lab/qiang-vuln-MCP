from __future__ import annotations

from typing import Any

from pipeline.contracts import SemanticChunk


def _get_value(item: Any, key: str, default: Any = None) -> Any:
    if isinstance(item, dict):
        return item.get(key, default)
    return getattr(item, key, default)


def _flush_chunk(
    chunks: list[SemanticChunk], *, chunk_id: int, doc_id: str, section: str, lines: list[str]
) -> int:
    text = "\n".join(x for x in lines if x.strip()).strip()
    if not text:
        return chunk_id
    chunks.append(
        SemanticChunk(
            chunk_id=f"chk-{chunk_id:04d}",
            doc_id=doc_id,
            section=section.strip() or "Untitled",
            chunk_text=text,
        )
    )
    return chunk_id + 1


def build_semantic_chunks(docs: list[Any]) -> list[SemanticChunk]:
    chunks: list[SemanticChunk] = []
    next_chunk_id = 1

    for doc in docs:
        doc_id = str(_get_value(doc, "doc_id", "doc-unknown"))
        content = str(_get_value(doc, "content", "") or "")
        current_section = "Document"
        buffer: list[str] = []

        for raw_line in content.splitlines():
            line = raw_line.rstrip()
            if line.strip().startswith("#"):
                next_chunk_id = _flush_chunk(
                    chunks,
                    chunk_id=next_chunk_id,
                    doc_id=doc_id,
                    section=current_section,
                    lines=buffer,
                )
                buffer = []
                current_section = line.lstrip("#").strip() or current_section
                continue

            if not line.strip():
                next_chunk_id = _flush_chunk(
                    chunks,
                    chunk_id=next_chunk_id,
                    doc_id=doc_id,
                    section=current_section,
                    lines=buffer,
                )
                buffer = []
                continue

            buffer.append(line)

        next_chunk_id = _flush_chunk(
            chunks,
            chunk_id=next_chunk_id,
            doc_id=doc_id,
            section=current_section,
            lines=buffer,
        )

    return chunks

