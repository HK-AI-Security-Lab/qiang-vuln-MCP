from __future__ import annotations

import json
from pathlib import Path

from knowledge.configured_ingestion import prepare_knowledge_sources
from knowledge.document_contracts import FetchResponse
from knowledge.document_sources import KnowledgeSourceConfig


def test_local_change_reuses_url_snapshot_until_explicit_refresh(tmp_path: Path) -> None:
    local = tmp_path / "guide.md"
    local.write_text("# First\nLocal revision one.\n", encoding="utf-8")
    calls: list[str] = []

    def fetcher(url: str, *, max_bytes: int, timeout_seconds: float):
        calls.append(url)
        return FetchResponse(
            url=url,
            status_code=200,
            headers={"Content-Type": "text/html"},
            body=b"<h1>Remote</h1><p>Stable remote knowledge.</p>",
        )

    config = KnowledgeSourceConfig(
        paths=(local,),
        urls=("https://docs.example.test/security",),
    )
    prepare_knowledge_sources(config, output_root=tmp_path / "output", fetcher=fetcher)
    assert len(calls) == 1

    local.write_text("# Second\nLocal revision two.\n", encoding="utf-8")
    second = prepare_knowledge_sources(
        config,
        output_root=tmp_path / "output",
        fetcher=fetcher,
    )
    assert second.reused is False
    assert len(calls) == 1

    prepare_knowledge_sources(
        config,
        output_root=tmp_path / "output",
        fetcher=fetcher,
        refresh=True,
    )
    assert len(calls) == 2

def test_file_move_reuses_index_and_refreshes_manifest_provenance(tmp_path: Path) -> None:
    old_dir = tmp_path / "old"
    new_dir = tmp_path / "new"
    old_dir.mkdir()
    new_dir.mkdir()
    old_document = old_dir / "guide.md"
    new_document = new_dir / "guide.md"
    content = "# Stable knowledge\nSame content, new managed location.\n"
    old_document.write_text(content, encoding="utf-8")

    output = tmp_path / "output"
    first = prepare_knowledge_sources(
        KnowledgeSourceConfig(paths=(old_document,), urls=()),
        output_root=output,
    )
    new_document.write_text(content, encoding="utf-8")
    old_document.unlink()

    second = prepare_knowledge_sources(
        KnowledgeSourceConfig(paths=(new_document,), urls=()),
        output_root=output,
    )

    manifest = json.loads(second.manifest_path.read_text(encoding="utf-8"))
    assert first.source_identity == second.source_identity
    assert second.reused is True
    assert manifest["local_sources"][0]["path"] == str(new_document.resolve())
