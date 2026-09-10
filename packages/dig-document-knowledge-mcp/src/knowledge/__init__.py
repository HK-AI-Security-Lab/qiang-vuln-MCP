"""Active hierarchical document ingestion and retrieval APIs."""

from .crawler import WikiCrawler, canonicalize_url
from .document_contracts import (
    SCHEMA_VERSION,
    CrawlPolicy,
    CrawlResult,
    FetchResponse,
    SourceSnapshot,
)
from .document_ingestion import (
    LEGACY_KNOWLEDGE_CARD_STATUS,
    DocumentIngestionResult,
    DocumentKnowledgeIngestion,
)
from .document_sources import (
    CrawlSettings,
    KnowledgeSourceConfig,
    LoadedLocalDocument,
    LocalDocument,
    SUPPORTED_DOCUMENT_SUFFIXES,
    discover_local_documents,
    extract_pdf_markdown,
    load_knowledge_source_config,
    load_local_document,
)
from .documents import DocumentSection, HierarchicalDocumentIndex, parse_document

__all__ = [
    "SCHEMA_VERSION",
    "CrawlPolicy",
    "CrawlResult",
    "CrawlSettings",
    "DocumentIngestionResult",
    "DocumentKnowledgeIngestion",
    "DocumentSection",
    "FetchResponse",
    "HierarchicalDocumentIndex",
    "KnowledgeSourceConfig",
    "LoadedLocalDocument",
    "LocalDocument",
    "LEGACY_KNOWLEDGE_CARD_STATUS",
    "SourceSnapshot",
    "SUPPORTED_DOCUMENT_SUFFIXES",
    "WikiCrawler",
    "canonicalize_url",
    "discover_local_documents",
    "extract_pdf_markdown",
    "load_knowledge_source_config",
    "load_local_document",
    "parse_document",
]
