"""Offline, provenance-preserving public Wiki knowledge ingestion."""

from .contracts import (
    SCHEMA_VERSION,
    CandidateKnowledgeCard,
    CanonicalKnowledgeCard,
    CrawlPolicy,
    FetchResponse,
    SourceSnapshot,
    StructuralBlock,
)
from .crawler import WikiCrawler, canonicalize_url
from .ingestion import KnowledgeIngestion
from .store import CanonicalStore

__all__ = [
    "SCHEMA_VERSION",
    "CandidateKnowledgeCard",
    "CanonicalKnowledgeCard",
    "CanonicalStore",
    "CrawlPolicy",
    "FetchResponse",
    "KnowledgeIngestion",
    "SourceSnapshot",
    "StructuralBlock",
    "WikiCrawler",
    "canonicalize_url",
]
