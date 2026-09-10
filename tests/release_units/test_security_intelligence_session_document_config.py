from __future__ import annotations

import json
from pathlib import Path

import yaml

from dig_mcp_gateway import SecurityIntelligenceConfig, SecurityIntelligenceSession
from knowledge.documents import HierarchicalDocumentIndex


def _code_preparer(config, run_id, run_root):
    return "idx_" + "a" * 64, "b" * 40, True


def test_session_accepts_one_yaml_source_config_and_reuses_it(tmp_path: Path) -> None:
    repository = tmp_path / "repo"
    repository.mkdir()
    documents = tmp_path / "experience"
    documents.mkdir()
    (documents / "memory.md").write_text(
        "# Memory validation\n## Environment failures\nDo not classify an HDC timeout as a model failure.\n",
        encoding="utf-8",
    )
    source_config = tmp_path / "knowledge-sources.yaml"
    source_config.write_text(
        yaml.safe_dump(
            {
                "schema_version": "1.0",
                "sources": {"paths": ["./experience"], "urls": []},
            },
            sort_keys=False,
        ),
        encoding="utf-8",
    )

    first = SecurityIntelligenceSession(
        SecurityIntelligenceConfig(
            repository_root=repository,
            workspace_root=tmp_path / "workspace",
            document_config_path=source_config,
            run_id="yaml-source-1",
        ),
        code_preparer=_code_preparer,
    )
    prepared = first.prepare()
    index = HierarchicalDocumentIndex.read(prepared.document_index_path)
    manifest = json.loads(prepared.document_manifest_path.read_text(encoding="utf-8"))
    assert index.search("HDC timeout model failure")
    assert manifest["source_config_path"] == str(source_config.resolve())
    assert prepared.reused_document_index is False
    first.close()

    second = SecurityIntelligenceSession(
        SecurityIntelligenceConfig(
            repository_root=repository,
            workspace_root=tmp_path / "workspace",
            document_config_path=source_config,
            run_id="yaml-source-2",
        ),
        code_preparer=_code_preparer,
    )
    assert second.prepare().reused_document_index is True

