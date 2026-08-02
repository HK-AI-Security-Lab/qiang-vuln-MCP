"""Offline ingestion orchestration: crawl, parse, extract, govern and persist."""

from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from typing import Dict, Iterable

from .contracts import CrawlPolicy, CrawlResult, SCHEMA_VERSION
from .crawler import Fetcher, WikiCrawler
from .extractor import CandidateExtractor, LLMBackend
from .quality import QualityGate
from .store import CanonicalStore
from .structural import parse_html_to_blocks


@dataclass(frozen=True)
class IngestionResult:
    store: CanonicalStore
    crawl_result: CrawlResult
    manifest_path: Path
    schema_version: str = SCHEMA_VERSION


class KnowledgeIngestion:
    """A deterministic boundary around injected fetch and LLM implementations."""

    def __init__(
        self,
        *,
        policy: CrawlPolicy,
        fetcher: Fetcher,
        llm_backend: LLMBackend,
        output_dir: Path,
        prompt_id: str,
        prompt_text: str,
    ) -> None:
        self.policy = policy
        self.fetcher = fetcher
        self.llm_backend = llm_backend
        self.store = CanonicalStore(Path(output_dir))
        self.prompt_id = prompt_id
        self.prompt_text = prompt_text

    def _current_page_hashes(self) -> Dict[str, str]:
        if not self.store.manifest_path.exists():
            return {}
        manifest = json.loads(self.store.manifest_path.read_text(encoding="utf-8"))
        page_hashes = manifest.get("page_hashes", {})
        if not isinstance(page_hashes, dict):
            return {}
        return {
            str(url): content_hash
            for url, content_hash in page_hashes.items()
            if isinstance(content_hash, str)
        }

    def run(self, input_urls: Iterable[str]) -> IngestionResult:
        urls = list(input_urls)
        crawl_result = WikiCrawler(
            self.policy,
            self.fetcher,
            known_page_hashes=self._current_page_hashes(),
        ).crawl(urls)

        blocks = []
        candidates = []
        extractor = CandidateExtractor(
            self.llm_backend,
            prompt_id=self.prompt_id,
            prompt_text=self.prompt_text,
        )
        for snapshot in crawl_result.snapshots:
            html = snapshot.raw_text
            snapshot_blocks = parse_html_to_blocks(snapshot, html)
            blocks.extend(snapshot_blocks)
            candidates.extend(extractor.extract(snapshot, snapshot_blocks))

        quality_report = QualityGate().evaluate(candidates, blocks)
        self.store.write_sources(crawl_result.snapshots)
        self.store.write_quality_report(quality_report)
        page_hashes = self._current_page_hashes()
        page_hashes.update(
            {
                snapshot.url: snapshot.content_hash
                for snapshot in crawl_result.snapshots
            }
        )
        manifest = {
            "schema_version": SCHEMA_VERSION,
            "input_urls": urls,
            "page_hashes": page_hashes,
            "artifact_hashes": self.store.artifact_hashes(),
            "model_id": str(getattr(self.llm_backend, "model_id", "")),
            "prompt_id": self.prompt_id,
            "prompt_hash": sha256(self.prompt_text.encode("utf-8")).hexdigest(),
            "run_metadata": {
                "captured_at": datetime.now(timezone.utc).isoformat(),
            },
            "statistics": {
                "pages_fetched": len(crawl_result.snapshots),
                "pages_failed": len(crawl_result.failures),
                "pages_skipped_unchanged": len(crawl_result.skipped_unchanged),
                "accepted": len(quality_report.accepted),
                "quarantine": len(quality_report.quarantine),
                "rejected": len(quality_report.rejected),
            },
            "failures": crawl_result.failures,
            "skipped_unchanged": crawl_result.skipped_unchanged,
        }
        manifest_path = self.store.write_manifest(manifest)
        return IngestionResult(
            store=self.store,
            crawl_result=crawl_result,
            manifest_path=manifest_path,
        )
