"""Hierarchical document index for agent-directed, bounded retrieval.

The index keeps complete H1/H2 sections instead of extracting many atomic rules.
Search returns compact previews; agents explicitly read a section when it matters.
Version metadata is a soft ranking signal and never an implicit exclusion filter.
"""

from __future__ import annotations

import json
import re
from dataclasses import asdict, dataclass, field
from hashlib import sha256
from html.parser import HTMLParser
from pathlib import Path
from typing import Any, Iterable, Mapping, Sequence

import yaml

from .bm25 import (
    BM25_ALGORITHM,
    BM25_ALGORITHM_VERSION,
    OkapiBm25Index,
    tokenize,
)


DOCUMENT_INDEX_SCHEMA_VERSION = "1.0"
_HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*$")
_VERSION_RE = re.compile(r"(?<!\w)v?\d+(?:\.\d+){1,3}(?:[-._][a-z0-9]+)?", re.I)


def _stable_id(prefix: str, *parts: str) -> str:
    digest = sha256("\0".join(parts).encode("utf-8")).hexdigest()
    return "{}_{}".format(prefix, digest)


def _tokens(value: str) -> set[str]:
    return set(tokenize(value))


@dataclass(frozen=True)
class DocumentSection:
    section_id: str
    document_id: str
    source_uri: str
    title: str
    heading_path: tuple[str, ...]
    text: str
    start_line: int
    end_line: int
    metadata: dict[str, Any] = field(default_factory=dict)
    schema_version: str = DOCUMENT_INDEX_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        value = asdict(self)
        value["heading_path"] = list(self.heading_path)
        return value

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "DocumentSection":
        return cls(
            section_id=str(value["section_id"]),
            document_id=str(value["document_id"]),
            source_uri=str(value["source_uri"]),
            title=str(value["title"]),
            heading_path=tuple(str(item) for item in value.get("heading_path", ())),
            text=str(value["text"]),
            start_line=int(value["start_line"]),
            end_line=int(value["end_line"]),
            metadata=dict(value.get("metadata", {})),
            schema_version=str(value.get("schema_version", DOCUMENT_INDEX_SCHEMA_VERSION)),
        )


class _HtmlToMarkdown(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.parts: list[str] = []
        self.heading_level: int | None = None
        self.in_pre = False

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        name = tag.lower()
        if name in {"h1", "h2", "h3"}:
            self.heading_level = int(name[1])
            self.parts.append("\n{} ".format("#" * self.heading_level))
        elif name == "pre":
            self.in_pre = True
            self.parts.append("\n```\n")
        elif name in {"p", "div", "section", "article", "br", "li"}:
            self.parts.append("\n")

    def handle_endtag(self, tag: str) -> None:
        name = tag.lower()
        if name in {"h1", "h2", "h3"}:
            self.heading_level = None
            self.parts.append("\n")
        elif name == "pre":
            self.in_pre = False
            self.parts.append("\n```\n")
        elif name in {"p", "div", "section", "article", "li"}:
            self.parts.append("\n")

    def handle_data(self, data: str) -> None:
        if self.in_pre:
            self.parts.append(data)
        else:
            self.parts.append(re.sub(r"\s+", " ", data))

    def value(self) -> str:
        return re.sub(r"\n{3,}", "\n\n", "".join(self.parts)).strip() + "\n"


def _frontmatter(text: str) -> tuple[dict[str, Any], str, int]:
    lines = text.splitlines(keepends=True)
    if not lines or lines[0].strip() != "---":
        return {}, text, 0
    for index in range(1, min(len(lines), 200)):
        if lines[index].strip() == "---":
            raw = "".join(lines[1:index])
            value = yaml.safe_load(raw) or {}
            return (dict(value) if isinstance(value, Mapping) else {}, "".join(lines[index + 1 :]), index + 1)
    return {}, text, 0


def _metadata(source_uri: str, supplied: Mapping[str, Any]) -> dict[str, Any]:
    value = dict(supplied)
    versions: list[str] = []
    for key in ("version", "versions", "release", "releases"):
        raw = value.get(key)
        items = raw if isinstance(raw, list) else [raw]
        versions.extend(str(item) for item in items if item not in (None, ""))
    versions.extend(_VERSION_RE.findall(source_uri))
    value["versions"] = sorted(set(versions))
    return value


def parse_document(
    text: str,
    *,
    source_uri: str,
    format: str = "markdown",
    metadata: Mapping[str, Any] | None = None,
    split_heading_levels: Sequence[int] = (1, 2),
) -> list[DocumentSection]:
    """Parse a document into coarse, parent-aware sections."""

    if format.lower() in {"html", "htm"}:
        parser = _HtmlToMarkdown()
        parser.feed(text)
        text = parser.value()
    frontmatter, body, line_offset = _frontmatter(text)
    combined_metadata = _metadata(source_uri, {**frontmatter, **dict(metadata or {})})
    lines = body.splitlines()
    headings: list[str] = []
    title = str(combined_metadata.get("title", "")).strip()
    document_id = _stable_id("doc", source_uri, sha256(text.encode("utf-8")).hexdigest())
    boundaries: list[tuple[int, tuple[str, ...]]] = [(0, ())]
    in_fence = False
    levels = set(int(level) for level in split_heading_levels)
    for index, line in enumerate(lines):
        if line.lstrip().startswith(("```", "~~~")):
            in_fence = not in_fence
            continue
        match = None if in_fence else _HEADING_RE.match(line)
        if not match:
            continue
        level = len(match.group(1))
        heading = match.group(2).strip().strip("#").strip()
        if not title and level == 1:
            title = heading
        headings = headings[: level - 1]
        headings.append(heading)
        if level in levels:
            boundaries.append((index, tuple(headings)))
    if not title:
        title = Path(source_uri).stem or source_uri
    unique_boundaries: list[tuple[int, tuple[str, ...]]] = []
    for boundary in boundaries:
        if unique_boundaries and unique_boundaries[-1][0] == boundary[0]:
            unique_boundaries[-1] = boundary
        else:
            unique_boundaries.append(boundary)
    sections: list[DocumentSection] = []
    for position, (start, heading_path) in enumerate(unique_boundaries):
        end = unique_boundaries[position + 1][0] if position + 1 < len(unique_boundaries) else len(lines)
        section_text = "\n".join(lines[start:end]).strip()
        if not section_text:
            continue
        start_line = start + 1 + line_offset
        end_line = end + line_offset
        section_id = _stable_id("sec", document_id, str(start_line), section_text)
        sections.append(
            DocumentSection(
                section_id=section_id,
                document_id=document_id,
                source_uri=source_uri,
                title=title,
                heading_path=heading_path,
                text=section_text,
                start_line=start_line,
                end_line=end_line,
                metadata=combined_metadata,
            )
        )
    return sections


class HierarchicalDocumentIndex:
    def __init__(self, sections: Iterable[DocumentSection]) -> None:
        self.sections = tuple(sections)
        self._by_id = {section.section_id: section for section in self.sections}
        if len(self._by_id) != len(self.sections):
            raise ValueError("duplicate document section_id")
        search_documents: list[tuple[str, ...]] = []
        for section in self.sections:
            heading_tokens = tokenize(" ".join((section.title, *section.heading_path)))
            body_tokens = tokenize(section.text)
            search_documents.append((*body_tokens, *heading_tokens, *heading_tokens))
        self._bm25 = OkapiBm25Index(search_documents)

    @classmethod
    def from_paths(
        cls,
        paths: Iterable[str | Path],
        *,
        source_root: str | Path | None = None,
    ) -> "HierarchicalDocumentIndex":
        root = Path(source_root).resolve() if source_root is not None else None
        sections: list[DocumentSection] = []
        for raw_path in paths:
            path = Path(raw_path).resolve(strict=True)
            if root is not None:
                try:
                    source_uri = path.relative_to(root).as_posix()
                except ValueError as exc:
                    raise ValueError("document path escapes source_root") from exc
            else:
                source_uri = path.as_posix()
            if path.suffix.lower() == ".pdf":
                from .document_sources import LocalDocument, load_local_document

                sections.extend(
                    load_local_document(LocalDocument(path, source_uri)).sections
                )
            else:
                format = "html" if path.suffix.lower() in {".html", ".htm"} else "markdown"
                sections.extend(
                    parse_document(
                        path.read_text(encoding="utf-8-sig"),
                        source_uri=source_uri,
                        format=format,
                    )
                )
        return cls(sections)

    def search(
        self,
        query: str,
        *,
        top_k: int = 5,
        version_hint: str = "",
    ) -> list[dict[str, Any]]:
        query = query.strip()
        if not query or not 1 <= top_k <= 20:
            raise ValueError("query and top_k between 1 and 20 are required")
        ranked: list[tuple[float, str, DocumentSection, float, float, float]] = []
        for hit, section in zip(self._bm25.scores(query), self.sections):
            bm25_score = hit.score
            phrase_bonus = 4.0 if query.lower() in section.text.lower() else 0.0
            version_bonus = 0.0
            if version_hint:
                versions = " ".join(str(item) for item in section.metadata.get("versions", ()))
                version_bonus = 2.0 if version_hint.lower() in versions.lower() else 0.0
            score = bm25_score + phrase_bonus + version_bonus
            if score > 0:
                ranked.append(
                    (
                        score,
                        section.section_id,
                        section,
                        bm25_score,
                        phrase_bonus,
                        version_bonus,
                    )
                )
        ranked.sort(key=lambda item: (-item[0], item[1]))
        return [
            self._preview(
                section,
                query,
                score,
                bm25_score=bm25_score,
                phrase_bonus=phrase_bonus,
                version_bonus=version_bonus,
            )
            for score, _, section, bm25_score, phrase_bonus, version_bonus in ranked[:top_k]
        ]

    @staticmethod
    def _preview(
        section: DocumentSection,
        query: str,
        score: float,
        *,
        bm25_score: float,
        phrase_bonus: float,
        version_bonus: float,
    ) -> dict[str, Any]:
        normalized = re.sub(r"\s+", " ", section.text).strip()
        lowered = normalized.lower()
        exact_position = lowered.find(query.lower())
        if exact_position >= 0:
            center = exact_position
        else:
            positions = [
                lowered.find(token)
                for token in _tokens(query)
                if len(token) > 1
            ]
            positions = [position for position in positions if position >= 0]
            center = min(positions) if positions else 0
        start = max(0, center - 240)
        end = min(len(normalized), start + 900)
        preview = ("…" if start else "") + normalized[start:end] + ("…" if end < len(normalized) else "")
        return {
            "section_id": section.section_id,
            "document_id": section.document_id,
            "source_uri": section.source_uri,
            "title": section.title,
            "heading_path": list(section.heading_path),
            "preview": preview,
            "start_line": section.start_line,
            "end_line": section.end_line,
            "metadata": dict(section.metadata),
            "score": round(score, 6),
            "ranking": {
                "algorithm": BM25_ALGORITHM,
                "version": BM25_ALGORITHM_VERSION,
                "bm25_score": round(bm25_score, 6),
                "phrase_bonus": phrase_bonus,
                "version_bonus": version_bonus,
            },
        }

    def read_section(self, section_id: str, *, offset: int = 0, max_chars: int = 12_000) -> dict[str, Any]:
        if section_id not in self._by_id:
            raise ValueError("unknown section_id")
        if not isinstance(offset, int) or offset < 0 or not 1 <= max_chars <= 24_000:
            raise ValueError("invalid offset or max_chars")
        section = self._by_id[section_id]
        text = section.text[offset : offset + max_chars]
        return {
            **{key: value for key, value in section.to_dict().items() if key != "text"},
            "text": text,
            "offset": offset,
            "next_offset": offset + len(text) if offset + len(text) < len(section.text) else None,
            "total_chars": len(section.text),
        }

    def outline(self, document_id: str) -> list[dict[str, Any]]:
        return [
            {
                "section_id": section.section_id,
                "heading_path": list(section.heading_path),
                "start_line": section.start_line,
                "end_line": section.end_line,
            }
            for section in self.sections
            if section.document_id == document_id
        ]

    def write(self, path: str | Path) -> None:
        target = Path(path)
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(
            json.dumps(
                {
                    "schema_version": DOCUMENT_INDEX_SCHEMA_VERSION,
                    "sections": [section.to_dict() for section in self.sections],
                },
                ensure_ascii=False,
                sort_keys=True,
                indent=2,
            )
            + "\n",
            encoding="utf-8",
        )

    @classmethod
    def read(cls, path: str | Path) -> "HierarchicalDocumentIndex":
        value = json.loads(Path(path).read_text(encoding="utf-8"))
        if value.get("schema_version") != DOCUMENT_INDEX_SCHEMA_VERSION:
            raise ValueError("unsupported document index schema")
        return cls(DocumentSection.from_dict(item) for item in value.get("sections", ()))
