"""Versioned contracts for static C/C++ code knowledge."""

from __future__ import annotations

import json
from dataclasses import dataclass, field, replace
from hashlib import sha256
from typing import Any, Dict, Iterable, Tuple


SCHEMA_VERSION = "1.0"
CODE_GRAPH_SCHEMA_VERSION = "2.0"


def _require_supported_schema(version: str) -> None:
    if str(version).split(".", 1)[0] != SCHEMA_VERSION.split(".", 1)[0]:
        raise ValueError("unsupported schema_version: {}".format(version))


def _require_supported_code_graph_schema(version: str) -> None:
    if str(version).split(".", 1)[0] != CODE_GRAPH_SCHEMA_VERSION.split(".", 1)[0]:
        raise ValueError("unsupported CodeGraph schema_version: {}".format(version))


def _stable_hash(value: Dict[str, Any]) -> str:
    return sha256(
        json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


@dataclass(frozen=True)
class CodeEntity:
    """A source-level function normalized from a static-analysis provider."""

    entity_id: str
    language: str
    repository: str
    source_commit: str
    path: str
    start_line: int
    end_line: int
    symbol: str
    signature: str
    source: str
    provenance: Dict[str, Any]
    metadata: Dict[str, Any] = field(default_factory=dict)
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        _require_supported_schema(self.schema_version)
        if not self.entity_id or not self.source_commit or not self.path or not self.symbol:
            raise ValueError("CodeEntity requires id, source_commit, path, and symbol")
        if self.start_line < 1 or self.end_line < self.start_line:
            raise ValueError("CodeEntity has an invalid source range")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "entity_id": self.entity_id,
            "language": self.language,
            "repository": self.repository,
            "source_commit": self.source_commit,
            "path": self.path,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "symbol": self.symbol,
            "signature": self.signature,
            "source": self.source,
            "provenance": dict(self.provenance),
            "metadata": dict(self.metadata),
            "schema_version": self.schema_version,
        }

    @classmethod
    def from_dict(cls, value: Dict[str, Any]) -> "CodeEntity":
        if "schema_version" not in value:
            raise ValueError("CodeEntity schema_version is required")
        return cls(
            entity_id=str(value["entity_id"]),
            language=str(value["language"]),
            repository=str(value.get("repository", "")),
            source_commit=str(value["source_commit"]),
            path=str(value["path"]),
            start_line=int(value["start_line"]),
            end_line=int(value["end_line"]),
            symbol=str(value["symbol"]),
            signature=str(value.get("signature", "")),
            source=str(value.get("source", "")),
            provenance=dict(value.get("provenance", {})),
            metadata=dict(value.get("metadata", {})),
            schema_version=str(value["schema_version"]),
        )


@dataclass(frozen=True)
class CallEdge:
    """A directed call from ``source_id`` to ``target_id``."""

    source_id: str
    target_id: str
    edge_type: str
    provenance: Dict[str, Any]
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        _require_supported_schema(self.schema_version)
        if not self.source_id or not self.target_id:
            raise ValueError("CallEdge requires source_id and target_id")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "source_id": self.source_id,
            "target_id": self.target_id,
            "edge_type": self.edge_type,
            "provenance": dict(self.provenance),
            "schema_version": self.schema_version,
        }

    @classmethod
    def from_dict(cls, value: Dict[str, Any]) -> "CallEdge":
        if "schema_version" not in value:
            raise ValueError("CallEdge schema_version is required")
        return cls(
            source_id=str(value["source_id"]),
            target_id=str(value["target_id"]),
            edge_type=str(value.get("edge_type", "direct")),
            provenance=dict(value.get("provenance", {})),
            schema_version=str(value["schema_version"]),
        )


@dataclass(frozen=True)
class CodeGraph:
    """Immutable, queryable static call graph snapshot."""

    repository: str
    source_commit: str
    provider: str
    provider_version: str
    entities: Tuple[CodeEntity, ...]
    edges: Tuple[CallEdge, ...]
    entry_points: Tuple[str, ...] = ()
    reachable_entity_ids: Tuple[str, ...] = ()
    repository_identity: str = ""
    source_snapshot_hash: str = ""
    snapshot_hash: str = ""
    schema_version: str = CODE_GRAPH_SCHEMA_VERSION

    def __post_init__(self) -> None:
        _require_supported_code_graph_schema(self.schema_version)
        if not self.source_commit or not self.provider:
            raise ValueError("CodeGraph requires source_commit and provider")
        entity_ids = [entity.entity_id for entity in self.entities]
        if len(entity_ids) != len(set(entity_ids)):
            raise ValueError("CodeGraph contains duplicate entity ids")
        known = set(entity_ids)
        if any(entry not in known for entry in self.entry_points):
            raise ValueError("CodeGraph entry point is not an entity")
        if any(entity_id not in known for entity_id in self.reachable_entity_ids):
            raise ValueError("CodeGraph reachability references an unknown entity")
        if any(edge.source_id not in known or edge.target_id not in known for edge in self.edges):
            raise ValueError("CodeGraph edge references an unknown entity")

    def to_dict(self, *, include_snapshot_hash: bool = False) -> Dict[str, Any]:
        value: Dict[str, Any] = {
            "repository": self.repository,
            "source_commit": self.source_commit,
            "provider": self.provider,
            "provider_version": self.provider_version,
            "entities": [
                entity.to_dict()
                for entity in sorted(self.entities, key=lambda entity: entity.entity_id)
            ],
            "edges": [
                edge.to_dict()
                for edge in sorted(
                    self.edges,
                    key=lambda edge: (edge.source_id, edge.target_id, edge.edge_type),
                )
            ],
            "entry_points": sorted(self.entry_points),
            "reachable_entity_ids": sorted(self.reachable_entity_ids),
            "repository_identity": self.repository_identity,
            "source_snapshot_hash": self.source_snapshot_hash,
            "schema_version": self.schema_version,
        }
        if include_snapshot_hash:
            value["snapshot_hash"] = self.snapshot_hash or self.content_hash()
        return value

    @classmethod
    def from_dict(cls, value: Dict[str, Any]) -> "CodeGraph":
        if "schema_version" not in value:
            raise ValueError("CodeGraph schema_version is required")
        graph = cls(
            repository=str(value.get("repository", "")),
            source_commit=str(value["source_commit"]),
            provider=str(value["provider"]),
            provider_version=str(value.get("provider_version", "")),
            entities=tuple(CodeEntity.from_dict(item) for item in value.get("entities", [])),
            edges=tuple(CallEdge.from_dict(item) for item in value.get("edges", [])),
            entry_points=tuple(str(item) for item in value.get("entry_points", [])),
            reachable_entity_ids=tuple(
                str(item) for item in value.get("reachable_entity_ids", [])
            ),
            repository_identity=str(value.get("repository_identity", "")),
            source_snapshot_hash=str(value.get("source_snapshot_hash", "")),
            snapshot_hash=str(value.get("snapshot_hash", "")),
            schema_version=str(value["schema_version"]),
        )
        expected_hash = graph.content_hash()
        if graph.snapshot_hash and graph.snapshot_hash != expected_hash:
            raise ValueError("CodeGraph snapshot_hash does not match artifact contents")
        return replace(graph, snapshot_hash=expected_hash)

    def content_hash(self) -> str:
        return _stable_hash(self.to_dict(include_snapshot_hash=False))

    def with_snapshot_hash(self, snapshot_hash: str | None = None) -> "CodeGraph":
        return replace(self, snapshot_hash=snapshot_hash or self.content_hash())

    def entity(self, entity_id: str) -> CodeEntity:
        for entity in self.entities:
            if entity.entity_id == entity_id:
                return entity
        raise KeyError(entity_id)

    def read_function(self, entity_id: str) -> Dict[str, Any]:
        return self.entity(entity_id).to_dict()

    def get_call_graph(
        self,
        entity_id: str,
        *,
        direction: str = "forward",
        depth: int = 1,
        node_limit: int = 50,
    ) -> Dict[str, Any]:
        if direction not in {"forward", "reverse"}:
            raise ValueError("direction must be forward or reverse")
        if not isinstance(depth, int) or isinstance(depth, bool) or depth < 0:
            raise ValueError("depth must be a non-negative integer")
        if not isinstance(node_limit, int) or isinstance(node_limit, bool) or node_limit < 1:
            raise ValueError("node_limit must be a positive integer")
        self.entity(entity_id)

        candidates: Dict[str, list[CallEdge]] = {}
        for edge in self.edges:
            key = edge.source_id if direction == "forward" else edge.target_id
            candidates.setdefault(key, []).append(edge)
        for edge_list in candidates.values():
            edge_list.sort(
                key=lambda edge: (
                    edge.target_id if direction == "forward" else edge.source_id,
                    edge.edge_type,
                )
            )

        visited = {entity_id}
        ordered_ids = [entity_id]
        selected_edges: list[CallEdge] = []
        frontier = [entity_id]
        truncated = False

        for _ in range(depth):
            next_frontier: list[str] = []
            for current in frontier:
                for edge in candidates.get(current, []):
                    adjacent = edge.target_id if direction == "forward" else edge.source_id
                    if adjacent not in visited:
                        if len(ordered_ids) >= node_limit:
                            truncated = True
                            continue
                        visited.add(adjacent)
                        ordered_ids.append(adjacent)
                        next_frontier.append(adjacent)
                    if adjacent in visited:
                        selected_edges.append(edge)
            frontier = next_frontier
            if not frontier and not truncated:
                break

        # Repeated edges may arise only from malformed input; retain first occurrence.
        deduplicated_edges: list[CallEdge] = []
        seen_edges: set[tuple[str, str, str]] = set()
        for edge in selected_edges:
            key = (edge.source_id, edge.target_id, edge.edge_type)
            if key not in seen_edges:
                seen_edges.add(key)
                deduplicated_edges.append(edge)

        return {
            "entity_id": entity_id,
            "direction": direction,
            "depth": depth,
            "node_limit": node_limit,
            "truncated": truncated,
            "nodes": [self.entity(current).to_dict() for current in ordered_ids],
            "edges": [edge.to_dict() for edge in deduplicated_edges],
            "snapshot_hash": self.snapshot_hash or self.content_hash(),
            "schema_version": self.schema_version,
        }


def code_graph_from_iterables(
    *,
    repository: str,
    source_commit: str,
    provider: str,
    provider_version: str,
    entities: Iterable[CodeEntity],
    edges: Iterable[CallEdge],
    entry_points: Iterable[str] = (),
    reachable_entity_ids: Iterable[str] = (),
    repository_identity: str = "",
    source_snapshot_hash: str = "",
) -> CodeGraph:
    """Small constructor that keeps adapter code independent of tuple details."""

    return CodeGraph(
        repository=repository,
        source_commit=source_commit,
        provider=provider,
        provider_version=provider_version,
        entities=tuple(sorted(entities, key=lambda entity: entity.entity_id)),
        edges=tuple(
            sorted(
                edges,
                key=lambda edge: (edge.source_id, edge.target_id, edge.edge_type),
            )
        ),
        entry_points=tuple(sorted(entry_points)),
        reachable_entity_ids=tuple(sorted(reachable_entity_ids)),
        repository_identity=repository_identity,
        source_snapshot_hash=source_snapshot_hash,
    ).with_snapshot_hash()
