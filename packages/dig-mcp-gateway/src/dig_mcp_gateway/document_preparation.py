"""Optional document-package integration used by SecurityIntelligenceSession."""

from __future__ import annotations

from pathlib import Path
from typing import Any


def prepare_session_document_index(
    config: Any,
    workspace: Path,
    *,
    document_fetcher: Any = None,
) -> tuple[Path, Path, bool]:
    """Prepare configured PDF/Markdown/HTML/URL sources without a hard SDK dependency."""

    try:
        from execution_audit import RunbookRegistry
        from knowledge.configured_ingestion import prepare_knowledge_sources
        from knowledge.document_sources import (
            CrawlSettings,
            KnowledgeSourceConfig,
            load_knowledge_source_config,
        )
    except ImportError as exc:
        raise RuntimeError(
            "document preparation requires dig-document-knowledge-mcp>=1.1,<2"
        ) from exc

    configured = (
        load_knowledge_source_config(config.document_config_path)
        if config.document_config_path is not None
        else None
    )
    paths = tuple(config.document_paths) + (configured.paths if configured else ())
    urls = tuple(config.document_urls) + (configured.urls if configured else ())
    crawl = configured.crawl if configured else CrawlSettings(
        max_depth=config.max_crawl_depth,
        max_pages=config.max_crawl_pages,
        max_response_bytes=config.max_response_bytes,
        fetch_timeout_seconds=config.fetch_timeout_seconds,
        robots_policy=config.robots_policy,
    )
    sources = KnowledgeSourceConfig(
        paths=paths,
        urls=urls,
        crawl=crawl,
        config_path=configured.config_path if configured else None,
    )
    runbook_store = (
        config.runbook_store_path.resolve()
        if config.runbook_store_path is not None
        else workspace / "operational-runbooks" / "runbooks.jsonl"
    )
    if config.operational_memory_enabled:
        registry = RunbookRegistry(runbook_store)
        registry.evaluate_all()
        active_runbooks = registry.active_documents()
    else:
        active_runbooks = ()
    result = prepare_knowledge_sources(
        sources,
        output_root=workspace / "document-indexes",
        refresh=config.refresh_documents,
        fetcher=document_fetcher,
        extra_documents=active_runbooks,
        manifest_metadata={
            "active_runbooks": [source_uri for source_uri, _, _ in active_runbooks],
            "runbook_store_path": str(runbook_store),
        },
        identity_namespaced=True,
        cache_dir=workspace / "document-source-cache",
    )
    return result.index_path, result.manifest_path, result.reused


__all__ = ["prepare_session_document_index"]
