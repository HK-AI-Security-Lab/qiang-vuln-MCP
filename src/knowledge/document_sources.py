"""Unified local/URL source configuration and cached local document parsing."""

from __future__ import annotations

import json
import re
import unicodedata
from dataclasses import asdict, dataclass
from hashlib import sha256
from pathlib import Path
from typing import Any, Mapping, Sequence

import yaml

from .documents import DocumentSection, HierarchicalDocumentIndex, parse_document


SOURCE_CONFIG_SCHEMA_VERSION = "1.0"
LOCAL_PARSER_VERSION = "1.1"
SUPPORTED_DOCUMENT_SUFFIXES = frozenset({".md", ".markdown", ".html", ".htm", ".pdf"})
_NUMBERED_SECTION_RE = re.compile(r"^(\d{1,3})\.\s+(.{2,100})$")
_NUMBERED_SUBSECTION_RE = re.compile(r"^(\d{1,3}(?:\.\d{1,3})+)\s+(.{2,100})$")
_CHINESE_PART_RE = re.compile(r"^第[一二三四五六七八九十百]+部分\s*[：:]?\s*(.{1,100})$")


@dataclass(frozen=True)
class CrawlSettings:
    max_depth: int = 2
    max_pages: int = 100
    max_response_bytes: int = 1_000_000
    fetch_timeout_seconds: float = 10.0
    robots_policy: str = "allow_all"

    def __post_init__(self) -> None:
        if not isinstance(self.max_depth, int) or isinstance(self.max_depth, bool) or self.max_depth < 0:
            raise ValueError("crawl.max_depth must be a non-negative integer")
        for name in ("max_pages", "max_response_bytes"):
            value = getattr(self, name)
            if not isinstance(value, int) or isinstance(value, bool) or value < 1:
                raise ValueError("crawl.{} must be a positive integer".format(name))
        if not isinstance(self.fetch_timeout_seconds, (int, float)) or isinstance(
            self.fetch_timeout_seconds, bool
        ) or self.fetch_timeout_seconds <= 0:
            raise ValueError("crawl.fetch_timeout_seconds must be positive")
        if self.robots_policy not in {"allow_all", "require_allow", "deny_all"}:
            raise ValueError("crawl.robots_policy must be allow_all, require_allow, or deny_all")

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)


@dataclass(frozen=True)
class KnowledgeSourceConfig:
    paths: tuple[Path, ...]
    urls: tuple[str, ...]
    output_root: Path | None = None
    crawl: CrawlSettings = CrawlSettings()
    config_path: Path | None = None

    def __post_init__(self) -> None:
        if not self.paths and not self.urls:
            raise ValueError("knowledge source config requires at least one path or URL")


@dataclass(frozen=True)
class LocalDocument:
    path: Path
    source_uri: str


@dataclass(frozen=True)
class LoadedLocalDocument:
    document: LocalDocument
    content_hash: str
    sections: tuple[DocumentSection, ...]
    cache_reused: bool


def _mapping(value: Any, name: str) -> Mapping[str, Any]:
    if value is None:
        return {}
    if not isinstance(value, Mapping):
        raise ValueError("{} must be a mapping".format(name))
    return value


def _string_list(value: Any, name: str) -> tuple[str, ...]:
    if value is None:
        return ()
    values = [value] if isinstance(value, str) else value
    if not isinstance(values, Sequence) or isinstance(values, (bytes, bytearray)):
        raise ValueError("{} must be a string or list of strings".format(name))
    result = tuple(str(item).strip() for item in values if str(item).strip())
    if len(result) != len(values):
        raise ValueError("{} cannot contain empty values".format(name))
    return result


def load_knowledge_source_config(path: str | Path) -> KnowledgeSourceConfig:
    """Load a YAML config; relative filesystem paths are relative to the YAML file."""

    config_path = Path(path).resolve(strict=True)
    value = yaml.safe_load(config_path.read_text(encoding="utf-8")) or {}
    root = _mapping(value, "knowledge config")
    if str(root.get("schema_version", SOURCE_CONFIG_SCHEMA_VERSION)) != SOURCE_CONFIG_SCHEMA_VERSION:
        raise ValueError("unsupported knowledge source config schema_version")
    sources = _mapping(root.get("sources"), "sources")
    base = config_path.parent
    paths = tuple(
        (base / item).resolve() if not Path(item).is_absolute() else Path(item).resolve()
        for item in _string_list(sources.get("paths"), "sources.paths")
    )
    urls = _string_list(sources.get("urls"), "sources.urls")
    raw_output = str(root.get("output_root", "")).strip()
    output_root = None
    if raw_output:
        output_path = Path(raw_output)
        output_root = (
            (base / output_path).resolve() if not output_path.is_absolute() else output_path.resolve()
        )
    crawl_value = _mapping(root.get("crawl"), "crawl")
    unknown_crawl = set(crawl_value) - {
        "max_depth",
        "max_pages",
        "max_response_bytes",
        "fetch_timeout_seconds",
        "robots_policy",
    }
    if unknown_crawl:
        raise ValueError("unsupported crawl settings: {}".format(", ".join(sorted(unknown_crawl))))
    crawl = CrawlSettings(**crawl_value)
    return KnowledgeSourceConfig(
        paths=paths,
        urls=urls,
        output_root=output_root,
        crawl=crawl,
        config_path=config_path,
    )


def discover_local_documents(inputs: Sequence[Path]) -> tuple[LocalDocument, ...]:
    """Recursively discover supported documents with stable, non-absolute source URIs."""

    rows: list[LocalDocument] = []
    seen: set[Path] = set()
    for position, raw in enumerate(inputs):
        path = Path(raw).resolve(strict=True)
        if path.is_file():
            if path.suffix.lower() not in SUPPORTED_DOCUMENT_SUFFIXES:
                raise ValueError("unsupported document file: {}".format(path))
            candidates = ((path, path.name),)
        elif path.is_dir():
            candidates = tuple(
                (candidate, candidate.relative_to(path).as_posix())
                for candidate in sorted(path.rglob("*"))
                if candidate.is_file()
                and candidate.suffix.lower() in SUPPORTED_DOCUMENT_SUFFIXES
            )
            if not candidates:
                raise ValueError(
                    "document directory contains no PDF, Markdown, or HTML: {}".format(path)
                )
        else:
            raise ValueError("document path is not a file or directory: {}".format(path))
        for candidate, relative in candidates:
            resolved = candidate.resolve(strict=True)
            if resolved in seen:
                continue
            seen.add(resolved)
            rows.append(LocalDocument(resolved, "local/{}/{}".format(position, relative)))
    return tuple(rows)


def _pdf_heading(line: str) -> str:
    stripped = line.strip()
    if not stripped or stripped.startswith("#"):
        return stripped
    part = _CHINESE_PART_RE.match(stripped)
    if part:
        return "## " + stripped
    subsection = _NUMBERED_SUBSECTION_RE.match(stripped)
    if subsection and not stripped.endswith(("。", "；", ";")):
        return "### " + stripped
    section = _NUMBERED_SECTION_RE.match(stripped)
    if section and not stripped.endswith(("。", "；", ";")):
        return "## " + stripped
    return stripped


def extract_pdf_markdown(path: str | Path) -> tuple[str, dict[str, Any]]:
    """Extract a text PDF into bounded Markdown while preserving source-page markers."""

    source = Path(path).resolve(strict=True)
    try:
        from pypdf import PdfReader
    except ImportError as exc:
        raise RuntimeError("PDF ingestion requires pypdf>=4.0") from exc
    reader = PdfReader(str(source))
    if reader.is_encrypted:
        try:
            unlocked = reader.decrypt("")
        except Exception as exc:
            raise ValueError("encrypted PDF cannot be read: {}".format(source)) from exc
        if not unlocked:
            raise ValueError("encrypted PDF requires a password: {}".format(source))
    pages: list[str] = []
    empty_pages: list[int] = []
    for page_number, page in enumerate(reader.pages, start=1):
        raw = unicodedata.normalize("NFKC", page.extract_text() or "")
        raw = raw.replace("\u00a0", " ").replace("\x00", "")
        lines = [_pdf_heading(line) for line in raw.splitlines()]
        body = "\n".join(lines).strip()
        if not body:
            empty_pages.append(page_number)
        pages.append("<!-- source_page: {} -->\n{}".format(page_number, body))
    markdown = "# {}\n\n{}\n".format(source.stem, "\n\n".join(pages)).strip() + "\n"
    metadata: dict[str, Any] = {
        "source_format": "pdf",
        "page_count": len(reader.pages),
        "pdf_extractor": "pypdf",
        "pdf_extraction_schema_version": LOCAL_PARSER_VERSION,
    }
    if empty_pages:
        metadata["empty_text_pages"] = empty_pages
    return markdown, metadata


def load_local_document(
    document: LocalDocument,
    *,
    cache_dir: str | Path | None = None,
) -> LoadedLocalDocument:
    """Parse one local document, reusing a content-addressed section cache when present."""

    content_hash = sha256(document.path.read_bytes()).hexdigest()
    cache_key = sha256(
        json.dumps(
            {
                "parser_version": LOCAL_PARSER_VERSION,
                "source_uri": document.source_uri,
                "content_hash": content_hash,
            },
            sort_keys=True,
            separators=(",", ":"),
        ).encode("utf-8")
    ).hexdigest()
    cache_path = Path(cache_dir) / (cache_key + ".json") if cache_dir is not None else None
    if cache_path is not None and cache_path.is_file():
        cached = HierarchicalDocumentIndex.read(cache_path)
        return LoadedLocalDocument(document, content_hash, cached.sections, True)

    suffix = document.path.suffix.lower()
    metadata: dict[str, Any] = {
        "content_hash": content_hash,
        "source_format": suffix.removeprefix("."),
    }
    if suffix == ".pdf":
        text, pdf_metadata = extract_pdf_markdown(document.path)
        metadata.update(pdf_metadata)
        format_name = "markdown"
    else:
        text = document.path.read_text(encoding="utf-8-sig")
        format_name = "html" if suffix in {".html", ".htm"} else "markdown"
    sections = tuple(
        parse_document(
            text,
            source_uri=document.source_uri,
            format=format_name,
            metadata=metadata,
        )
    )
    if not sections:
        raise ValueError("document produced no indexable text: {}".format(document.path))
    if cache_path is not None:
        HierarchicalDocumentIndex(sections).write(cache_path)
    return LoadedLocalDocument(document, content_hash, sections, False)


__all__ = [
    "CrawlSettings",
    "KnowledgeSourceConfig",
    "LOCAL_PARSER_VERSION",
    "LoadedLocalDocument",
    "LocalDocument",
    "SOURCE_CONFIG_SCHEMA_VERSION",
    "SUPPORTED_DOCUMENT_SUFFIXES",
    "discover_local_documents",
    "extract_pdf_markdown",
    "load_knowledge_source_config",
    "load_local_document",
]
