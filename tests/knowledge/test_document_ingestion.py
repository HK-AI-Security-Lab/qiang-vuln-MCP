from __future__ import annotations

import json
from pathlib import Path

from knowledge import CrawlPolicy, FetchResponse
from knowledge.document_cli import main as document_main
from knowledge.document_ingestion import DocumentKnowledgeIngestion, LEGACY_KNOWLEDGE_CARD_STATUS


def test_crawler_writes_parent_sections_and_preserves_unchanged_index(tmp_path: Path) -> None:
    bodies = {
        "https://docs.example.test/security": b"<h1>Architecture</h1><h2>IPC</h2><p>Validate the token before dispatch.</p>",
    }

    def fetch(url: str, *, max_bytes: int, timeout_seconds: float = 10.0):
        return FetchResponse(url, 200, {"Content-Type": "text/html"}, bodies[url])

    ingestion = DocumentKnowledgeIngestion(
        policy=CrawlPolicy(
            allowed_host="docs.example.test",
            allowed_path_prefixes=("/",),
            max_pages=2,
        ),
        fetcher=fetch,
        output_dir=tmp_path,
    )
    first = ingestion.run(bodies)
    second = ingestion.run(bodies)

    assert first.index.search("token dispatch")[0]["heading_path"] == ["Architecture", "IPC"]
    assert len(second.index.sections) == len(first.index.sections)
    assert second.crawl_result.skipped_unchanged
    manifest = json.loads(first.manifest_path.read_text(encoding="utf-8"))
    snapshot = next(iter(manifest["snapshots"].values()))
    assert (tmp_path / snapshot["path"]).read_bytes() == bodies["https://docs.example.test/security"]
    assert manifest["legacy_card_pipeline"] == "disabled"
    assert LEGACY_KNOWLEDGE_CARD_STATUS == "disabled"


def test_default_document_cli_builds_hierarchical_index_without_cards(tmp_path: Path) -> None:
    source = tmp_path / "docs"
    source.mkdir()
    (source / "security.md").write_text(
        "# Architecture\n## IPC\nValidate the token before dispatch.\n",
        encoding="utf-8",
    )
    output = tmp_path / "output"

    document_main(
        ["--source-root", str(source), "--output-root", str(output)]
    )

    manifest = json.loads(
        (output / "documents" / "manifest.json").read_text(encoding="utf-8")
    )
    assert manifest["status"] == "active"
    assert manifest["legacy_card_pipeline"] == "disabled"
    assert manifest["section_count"] == 2
