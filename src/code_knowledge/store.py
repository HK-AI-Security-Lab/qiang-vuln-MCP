"""Filesystem persistence for immutable CodeGraph snapshots."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict

from .contracts import CODE_GRAPH_SCHEMA_VERSION, CodeGraph


class CodeGraphStore:
    """Persists exactly one current graph; it never searches historical output."""

    def __init__(self, root: Path, *, max_output_bytes: int | None = None) -> None:
        if max_output_bytes is not None and (
            not isinstance(max_output_bytes, int)
            or isinstance(max_output_bytes, bool)
            or max_output_bytes < 1
        ):
            raise ValueError("max_output_bytes must be a positive integer or None")
        self.root = Path(root)
        self.graph_path = self.root / "code_graph.json"
        self.manifest_path = self.root / "manifest.json"
        self.max_output_bytes = max_output_bytes

    def _serialize(self, value: Dict[str, Any], *, indent: int = 2) -> str:
        serialized = json.dumps(value, ensure_ascii=False, sort_keys=True, indent=indent) + "\n"
        if self.max_output_bytes is not None and len(serialized.encode("utf-8")) > self.max_output_bytes:
            raise ValueError("CodeGraph output exceeds the configured size limit")
        return serialized

    def write(
        self, graph: CodeGraph, *, manifest_metadata: Dict[str, Any] | None = None
    ) -> str:
        self._validate_graph_provenance(graph)
        graph = graph.with_snapshot_hash()
        graph_text = self._serialize(graph.to_dict(include_snapshot_hash=True))
        manifest = {
            "artifact_hash": graph.snapshot_hash,
            "provider": graph.provider,
            "provider_version": graph.provider_version,
            "schema_version": graph.schema_version,
            "source_commit": graph.source_commit,
            "repository_identity": graph.repository_identity,
            "source_snapshot_hash": graph.source_snapshot_hash,
        }
        if manifest_metadata:
            manifest.update(manifest_metadata)
        manifest_text = self._serialize(manifest)
        self.root.mkdir(parents=True, exist_ok=True)
        self.graph_path.write_text(graph_text, encoding="utf-8")
        self.manifest_path.write_text(manifest_text, encoding="utf-8")
        return graph.snapshot_hash

    def read(self) -> CodeGraph:
        if not self.graph_path.exists() or not self.manifest_path.exists():
            raise FileNotFoundError("CodeGraph snapshot or manifest is missing")
        payload = json.loads(self.graph_path.read_text(encoding="utf-8"))
        if not isinstance(payload, dict):
            raise ValueError("CodeGraph artifact must be a JSON object")
        graph = CodeGraph.from_dict(payload)
        self._validate_graph_provenance(graph)
        manifest = self.read_manifest()
        expected_provenance = {
            "artifact_hash": graph.snapshot_hash,
            "provider": graph.provider,
            "provider_version": graph.provider_version,
            "schema_version": graph.schema_version,
            "source_commit": graph.source_commit,
            "repository_identity": graph.repository_identity,
            "source_snapshot_hash": graph.source_snapshot_hash,
        }
        for field, expected in expected_provenance.items():
            if manifest.get(field) != expected:
                raise ValueError("CodeGraph manifest {} does not match graph".format(field))
        return graph

    def read_manifest(self) -> Dict[str, Any]:
        if not self.manifest_path.exists():
            raise FileNotFoundError("CodeGraph manifest is missing")
        value = json.loads(self.manifest_path.read_text(encoding="utf-8"))
        if not isinstance(value, dict):
            raise ValueError("CodeGraph manifest must be a JSON object")
        required = {
            "artifact_hash",
            "provider",
            "provider_version",
            "schema_version",
            "source_commit",
            "repository_identity",
            "source_snapshot_hash",
        }
        if not required.issubset(value):
            raise ValueError("CodeGraph manifest is missing required provenance")
        schema_version = str(value["schema_version"])
        if schema_version.split(".", 1)[0] != CODE_GRAPH_SCHEMA_VERSION.split(".", 1)[0]:
            raise ValueError(
                "unsupported CodeGraph manifest schema_version: {}".format(schema_version)
            )
        return value

    @staticmethod
    def _validate_graph_provenance(graph: CodeGraph) -> None:
        for field in ("repository_identity", "source_snapshot_hash"):
            if not getattr(graph, field):
                raise ValueError("CodeGraph {} is required".format(field))
