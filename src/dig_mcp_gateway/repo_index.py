"""Tree-sitter backend port and SCIP JSON evidence adapter."""

from __future__ import annotations

import json
import time
from dataclasses import dataclass, field
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import Any, Iterable, Mapping, Protocol, Sequence

from .analyzers import (
    AnalyzerArtifact,
    AnalyzerError,
    AnalyzerRequest,
    AnalyzerResult,
    file_sha256,
    make_evidence,
)


SCIP_ROLE_BITS = {
    1: "definition",
    2: "import",
    4: "write",
    8: "read",
    16: "generated",
    32: "test",
    64: "forward_definition",
}


def _safe_relative_path(value: str) -> str:
    path = PurePosixPath(str(value).replace("\\", "/"))
    if not str(value) or path.is_absolute() or ".." in path.parts:
        raise AnalyzerError("index path must be repository-relative")
    return path.as_posix()


@dataclass(frozen=True)
class SyntaxObservation:
    path: str
    kind: str
    name: str
    start_line: int
    start_column: int = 1
    end_line: int = 0
    end_column: int = 0
    symbol: str = ""
    attributes: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        object.__setattr__(self, "path", _safe_relative_path(self.path))
        if not self.kind or not self.name or self.start_line < 1:
            raise AnalyzerError("syntax observations require kind, name, and positive line")
        object.__setattr__(self, "attributes", MappingProxyType(dict(self.attributes)))


class TreeSitterBackend(Protocol):
    """Language-specific adapter around a configured tree-sitter parser/query."""

    name: str
    version: str

    def observe(self, path: Path, source: bytes) -> Iterable[SyntaxObservation]: ...


class TreeSitterProvider:
    """Bounded repository indexer using injected tree-sitter language backends."""

    service = "repo_index"

    def __init__(
        self,
        backends: Mapping[str, TreeSitterBackend],
        *,
        max_files: int = 100_000,
        max_file_bytes: int = 4 * 1024 * 1024,
    ) -> None:
        self.backends = {
            (suffix if str(suffix).startswith(".") else ".{}".format(suffix)).lower(): backend
            for suffix, backend in backends.items()
        }
        self.max_files = int(max_files)
        self.max_file_bytes = int(max_file_bytes)
        if self.max_files < 1 or self.max_file_bytes < 1:
            raise AnalyzerError("tree-sitter bounds must be positive")

    def availability(self) -> tuple[bool, str]:
        return bool(self.backends), "no tree-sitter language backend is configured"

    def analyze(self, request: AnalyzerRequest) -> AnalyzerResult:
        started = time.monotonic()
        evidence: list[Mapping[str, Any]] = []
        diagnostics: list[str] = []
        scanned = 0
        try:
            for path in sorted(request.repository_root.rglob("*")):
                if not path.is_file() or path.suffix.lower() not in self.backends:
                    continue
                try:
                    path.resolve().relative_to(request.repository_root)
                except ValueError:
                    diagnostics.append(
                        "skipped file resolving outside repository: {}".format(path)
                    )
                    continue
                relative = path.relative_to(request.repository_root).as_posix()
                if any(PurePosixPath(relative).match(pattern) for pattern in request.exclude_paths):
                    continue
                if request.include_paths and not any(
                    PurePosixPath(relative).match(pattern) for pattern in request.include_paths
                ):
                    continue
                scanned += 1
                if scanned > self.max_files:
                    raise AnalyzerError("tree-sitter max_files limit exceeded")
                if path.stat().st_size > self.max_file_bytes:
                    diagnostics.append("skipped oversized file: {}".format(relative))
                    continue
                backend = self.backends[path.suffix.lower()]
                for observation in backend.observe(path, path.read_bytes()):
                    if observation.path != relative:
                        raise AnalyzerError("tree-sitter backend returned a mismatched path")
                    location = {
                        "path": observation.path,
                        "start_line": observation.start_line,
                        "start_column": observation.start_column,
                    }
                    if observation.end_line:
                        location["end_line"] = observation.end_line
                    if observation.end_column:
                        location["end_column"] = observation.end_column
                    evidence.append(
                        make_evidence(
                            service=self.service,
                            kind="syntax_symbol",
                            summary="{} {}".format(observation.kind, observation.name),
                            locations=(location,),
                            data={
                                "syntax_kind": observation.kind,
                                "name": observation.name,
                                "symbol": observation.symbol,
                                "attributes": dict(observation.attributes),
                            },
                            provenance={
                                "service": self.service,
                                "analyzer": backend.name,
                                "analyzer_version": backend.version,
                                "snapshot_id": request.snapshot_id,
                            },
                            snapshot_id=request.snapshot_id,
                        )
                    )
            return AnalyzerResult(
                service=self.service,
                status="ok",
                evidence=tuple(evidence),
                diagnostics=tuple(diagnostics),
                elapsed_ms=int((time.monotonic() - started) * 1000),
            )
        except Exception as exc:
            return AnalyzerResult(
                service=self.service,
                status="failed",
                diagnostics=("{}: {}".format(type(exc).__name__, exc),),
                elapsed_ms=int((time.monotonic() - started) * 1000),
            )


def _scip_roles(raw: Any) -> list[str]:
    if isinstance(raw, list):
        return sorted({str(item).lower() for item in raw})
    if isinstance(raw, int):
        return [name for bit, name in SCIP_ROLE_BITS.items() if raw & bit]
    return []


def normalize_scip_json(
    document: Mapping[str, Any],
    *,
    artifact_sha256: str,
    snapshot_id: str = "",
) -> tuple[dict[str, Any], ...]:
    documents = document.get("documents")
    if not isinstance(documents, list):
        raise AnalyzerError("SCIP JSON documents must be an array")
    metadata = document.get("metadata")
    tool_info = metadata.get("toolInfo", {}) if isinstance(metadata, Mapping) else {}
    tool_name = str(tool_info.get("name") or "scip") if isinstance(tool_info, Mapping) else "scip"
    tool_version = str(tool_info.get("version") or "") if isinstance(tool_info, Mapping) else ""
    output: list[dict[str, Any]] = []
    for item in documents:
        if not isinstance(item, Mapping):
            raise AnalyzerError("SCIP document must be an object")
        relative = _safe_relative_path(str(item.get("relativePath") or item.get("relative_path") or ""))
        occurrences = item.get("occurrences", [])
        if not isinstance(occurrences, list):
            raise AnalyzerError("SCIP occurrences must be an array")
        for occurrence in occurrences:
            if not isinstance(occurrence, Mapping):
                raise AnalyzerError("SCIP occurrence must be an object")
            raw_range = occurrence.get("range")
            if not isinstance(raw_range, list) or len(raw_range) not in {3, 4} or not all(
                isinstance(value, int) and value >= 0 for value in raw_range
            ):
                raise AnalyzerError("SCIP range must have three or four non-negative integers")
            start_line, start_column = raw_range[0] + 1, raw_range[1] + 1
            end_line = (raw_range[2] + 1) if len(raw_range) == 4 else start_line
            end_column = (raw_range[3] + 1) if len(raw_range) == 4 else (raw_range[2] + 1)
            symbol = str(occurrence.get("symbol") or "")
            roles = _scip_roles(occurrence.get("symbolRoles", occurrence.get("symbol_roles", 0)))
            output.append(
                make_evidence(
                    service="repo_index",
                    kind="symbol_occurrence",
                    summary="{} {}".format("/".join(roles) or "reference", symbol or "local symbol"),
                    locations=(
                        {
                            "path": relative,
                            "start_line": start_line,
                            "start_column": start_column,
                            "end_line": end_line,
                            "end_column": end_column,
                        },
                    ),
                    data={"symbol": symbol, "roles": roles},
                    provenance={
                        "service": "repo_index",
                        "analyzer": tool_name,
                        "analyzer_version": tool_version,
                        "artifact_sha256": artifact_sha256,
                        "snapshot_id": snapshot_id,
                    },
                    snapshot_id=snapshot_id,
                )
            )
    return tuple(output)


class ScipJsonProvider:
    """Consume protobuf-JSON exported from a SCIP index without a hard protobuf dep."""

    service = "repo_index"

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)

    def availability(self) -> tuple[bool, str]:
        return self.path.is_file(), "SCIP JSON artifact is missing: {}".format(self.path)

    def analyze(self, request: AnalyzerRequest) -> AnalyzerResult:
        started = time.monotonic()
        try:
            path = self.path.resolve()
            digest = file_sha256(path)
            value = json.loads(path.read_text(encoding="utf-8"))
            if not isinstance(value, Mapping):
                raise AnalyzerError("SCIP JSON root must be an object")
            evidence = normalize_scip_json(
                value,
                artifact_sha256=digest,
                snapshot_id=request.snapshot_id,
            )
            return AnalyzerResult(
                service=self.service,
                status="ok",
                evidence=evidence,
                artifacts=(
                    AnalyzerArtifact(
                        service=self.service,
                        format="scip-json",
                        path=path,
                        sha256=digest,
                        metadata={"source": "external"},
                    ),
                ),
                elapsed_ms=int((time.monotonic() - started) * 1000),
            )
        except Exception as exc:
            return AnalyzerResult(
                service=self.service,
                status="failed",
                diagnostics=("{}: {}".format(type(exc).__name__, exc),),
                elapsed_ms=int((time.monotonic() - started) * 1000),
            )
