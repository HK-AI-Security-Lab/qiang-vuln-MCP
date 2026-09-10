"""Crawler-to-hierarchical-index ingestion without atomic knowledge-card extraction."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from typing import Dict, Iterable

from .document_contracts import CrawlPolicy, CrawlResult
from .crawler import Fetcher, WikiCrawler
from .documents import DocumentSection, HierarchicalDocumentIndex, parse_document


DOCUMENT_INGESTION_SCHEMA_VERSION = "1.0"


@dataclass(frozen=True)
class DocumentIngestionResult:
    index: HierarchicalDocumentIndex
    crawl_result: CrawlResult
    index_path: Path
    manifest_path: Path


class DocumentKnowledgeIngestion:
    """Make fetched HTML/Markdown available to the parent-section MCP index."""

    def __init__(
        self,
        *,
        policy: CrawlPolicy,
        fetcher: Fetcher,
        output_dir: str | Path,
    ) -> None:
        self.policy = policy
        self.fetcher = fetcher
        self.output_dir = Path(output_dir)
        self.index_path = self.output_dir / "documents" / "index.json"
        self.manifest_path = self.output_dir / "documents" / "manifest.json"

    def _current_manifest(self) -> dict[str, object]:
        if not self.manifest_path.is_file():
            return {}
        value = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        return dict(value) if isinstance(value, dict) else {}

    def _current_page_hashes(self) -> Dict[str, str]:
        hashes = self._current_manifest().get("page_hashes", {})
        return {
            str(url): str(content_hash)
            for url, content_hash in hashes.items()
            if isinstance(url, str) and isinstance(content_hash, str)
        } if isinstance(hashes, dict) else {}

    def run(self, input_urls: Iterable[str]) -> DocumentIngestionResult:
        urls = list(input_urls)
        previous_manifest = self._current_manifest()
        page_hashes = self._current_page_hashes()
        previous_snapshots = previous_manifest.get("snapshots", {})
        snapshot_records = (
            dict(previous_snapshots) if isinstance(previous_snapshots, dict) else {}
        )
        snapshot_dir = self.output_dir / "documents" / "snapshots"
        snapshot_dir.mkdir(parents=True, exist_ok=True)
        crawl_result = WikiCrawler(
            self.policy,
            self.fetcher,
            known_page_hashes=page_hashes,
        ).crawl(urls)
        existing = (
            list(HierarchicalDocumentIndex.read(self.index_path).sections)
            if self.index_path.is_file()
            else []
        )
        changed_urls = {snapshot.url for snapshot in crawl_result.snapshots}
        retained = [section for section in existing if section.source_uri not in changed_urls]
        incoming: list[DocumentSection] = []
        for snapshot in crawl_result.snapshots:
            content_type = " ".join(
                "{} {}".format(key, value)
                for key, value in snapshot.headers.items()
                if key.lower() == "content-type"
            ).lower()
            format = (
                "markdown"
                if "markdown" in content_type or snapshot.url.lower().endswith((".md", ".markdown"))
                else "html"
            )
            suffix = ".md" if format == "markdown" else ".html"
            snapshot_path = snapshot_dir / (snapshot.content_hash + suffix)
            snapshot_path.write_bytes(snapshot.raw_content)
            relative_snapshot_path = snapshot_path.relative_to(self.output_dir).as_posix()
            snapshot_records[snapshot.url] = {
                "content_hash": snapshot.content_hash,
                "path": relative_snapshot_path,
                "captured_at": snapshot.captured_at,
                "content_type": content_type,
            }
            incoming.extend(
                parse_document(
                    snapshot.raw_text,
                    source_uri=snapshot.url,
                    format=format,
                    metadata={
                        "content_hash": snapshot.content_hash,
                        "captured_at": snapshot.captured_at,
                        "parent_url": snapshot.parent_url,
                        "snapshot_path": relative_snapshot_path,
                    },
                )
            )
            page_hashes[snapshot.url] = snapshot.content_hash
        index = HierarchicalDocumentIndex((*retained, *incoming))
        index.write(self.index_path)
        index_hash = sha256(self.index_path.read_bytes()).hexdigest()
        manifest = {
            "schema_version": DOCUMENT_INGESTION_SCHEMA_VERSION,
            "status": "active",
            "mode": "web_crawl",
            "legacy_card_pipeline": "disabled",
            "input_urls": urls,
            "page_hashes": page_hashes,
            "snapshots": snapshot_records,
            "index_path": self.index_path.relative_to(self.output_dir).as_posix(),
            "index_hash": index_hash,
            "document_count": len({section.document_id for section in index.sections}),
            "section_count": len(index.sections),
            "run_metadata": {"captured_at": datetime.now(timezone.utc).isoformat()},
            "failures": crawl_result.failures,
            "skipped_unchanged": crawl_result.skipped_unchanged,
        }
        self.manifest_path.parent.mkdir(parents=True, exist_ok=True)
        self.manifest_path.write_text(
            json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
            encoding="utf-8",
        )
        return DocumentIngestionResult(index, crawl_result, self.index_path, self.manifest_path)


LEGACY_KNOWLEDGE_CARD_STATUS = "disabled"
"""The atomic card extractor is stopped and reachable only through explicit legacy entry points."""
