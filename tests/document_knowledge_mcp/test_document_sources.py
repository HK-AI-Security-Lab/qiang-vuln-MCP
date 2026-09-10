from __future__ import annotations

import json
import sys
from pathlib import Path
from types import SimpleNamespace

import yaml

from knowledge.document_cli import main as document_main
from knowledge.document_sources import (
    LocalDocument,
    discover_local_documents,
    load_knowledge_source_config,
    load_local_document,
)


class _FakePage:
    def __init__(self, text: str) -> None:
        self.text = text

    def extract_text(self) -> str:
        return self.text


class _FakeReader:
    is_encrypted = False

    def __init__(self, path: str) -> None:
        self.pages = [
            _FakePage("实验日报\n14. QEMU 启动相关问题\n14.1 WHPX MSI 注入失败"),
            _FakePage("15. HDC 控制面问题\n15.5 file send 的 Windows 策略拦截"),
        ]


def test_pdf_is_extracted_into_parent_sections_and_cached(
    tmp_path: Path, monkeypatch
) -> None:
    monkeypatch.setitem(sys.modules, "pypdf", SimpleNamespace(PdfReader=_FakeReader))
    pdf = tmp_path / "experience.pdf"
    pdf.write_bytes(b"%PDF-fake-for-parser-boundary-test")
    document = LocalDocument(pdf, "local/0/experience.pdf")
    cache = tmp_path / "cache"

    first = load_local_document(document, cache_dir=cache)
    second = load_local_document(document, cache_dir=cache)

    assert first.cache_reused is False
    assert second.cache_reused is True
    assert len(first.sections) >= 3
    assert first.sections[0].metadata["source_format"] == "pdf"
    assert first.sections[0].metadata["page_count"] == 2
    assert any("WHPX MSI" in section.text for section in first.sections)
    assert any("source_page: 2" in section.text for section in first.sections)


def test_yaml_config_resolves_paths_and_cli_reuses_unchanged_index(
    tmp_path: Path, capsys
) -> None:
    docs = tmp_path / "docs"
    docs.mkdir()
    (docs / "guide.md").write_text(
        "# Memory safety\n## ASAN evidence\nKeep the original report.\n",
        encoding="utf-8",
    )
    (docs / "guide.html").write_text(
        "<h1>QEMU</h1><h2>HDC</h2><p>Probe the guest shell.</p>",
        encoding="utf-8",
    )
    (docs / "ignored.txt").write_text("not indexed", encoding="utf-8")
    config_path = tmp_path / "knowledge-sources.yaml"
    config_path.write_text(
        yaml.safe_dump(
            {
                "schema_version": "1.0",
                "output_root": "./index-output",
                "sources": {"paths": ["./docs"], "urls": []},
                "crawl": {"max_depth": 1, "max_pages": 20},
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )

    loaded = load_knowledge_source_config(config_path)
    discovered = discover_local_documents(loaded.paths)
    assert {item.path.suffix for item in discovered} == {".md", ".html"}
    assert loaded.output_root == (tmp_path / "index-output").resolve()

    document_main(["--config", str(config_path)])
    first_output = json.loads(capsys.readouterr().out)
    document_main(["--config", str(config_path)])
    second_output = json.loads(capsys.readouterr().out)

    assert first_output["reused"] is False
    assert second_output["reused"] is True
    assert second_output["document_count"] == 2

