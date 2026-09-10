"""Provider-neutral contracts for security code intelligence evidence."""

from __future__ import annotations

import json
from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import PurePosixPath, PureWindowsPath
from typing import Any, Dict, Iterable, Mapping, Tuple


SECURITY_CONTRACT_SCHEMA_VERSION = "1.0"
SUPPORTED_QUERY_KINDS = frozenset(
    {
        "find_symbols",
        "read_symbol",
        "read_source_file",
        "call_graph",
        "control_flow",
        "data_flow",
        "discover_sinks",
    }
)
SUPPORTED_VERDICTS = frozenset({"vulnerable", "protected", "inconclusive"})
MAX_QUERY_RESULTS = 10_000
MAX_QUERY_DEPTH = 20


def _require_supported_schema(version: str) -> None:
    if str(version).split(".", 1)[0] != SECURITY_CONTRACT_SCHEMA_VERSION.split(".", 1)[0]:
        raise ValueError("unsupported security contract schema_version: {}".format(version))


def _canonical_json(value: Any) -> str:
    try:
        return json.dumps(
            value,
            ensure_ascii=False,
            sort_keys=True,
            separators=(",", ":"),
            allow_nan=False,
        )
    except (TypeError, ValueError) as exc:
        raise ValueError("value must be JSON-compatible") from exc


def _stable_id(prefix: str, value: Mapping[str, Any]) -> str:
    digest = sha256(_canonical_json(value).encode("utf-8")).hexdigest()
    return "{}_{}".format(prefix, digest)


def _positive_int(value: Any, name: str, *, maximum: int | None = None) -> int:
    if not isinstance(value, int) or isinstance(value, bool) or value < 1:
        raise ValueError("{} must be a positive integer".format(name))
    if maximum is not None and value > maximum:
        raise ValueError("{} must be at most {}".format(name, maximum))
    return value


def _relative_path(value: str, name: str = "path") -> str:
    text = str(value).replace("\\", "/")
    posix = PurePosixPath(text)
    windows = PureWindowsPath(value)
    if (
        not text
        or posix.is_absolute()
        or windows.is_absolute()
        or windows.drive
        or any(part == ".." for part in posix.parts)
    ):
        raise ValueError("{} must be a repository-relative path".format(name))
    normalized = posix.as_posix()
    if normalized in {"", "."}:
        raise ValueError("{} must be a repository-relative path".format(name))
    return normalized


def _string_tuple(values: Iterable[Any], name: str) -> Tuple[str, ...]:
    normalized = tuple(str(value).strip() for value in values)
    if any(not value for value in normalized):
        raise ValueError("{} contains an empty value".format(name))
    if len(normalized) != len(set(normalized)):
        raise ValueError("{} contains duplicate values".format(name))
    return normalized


@dataclass(frozen=True)
class IndexRequest:
    """A bounded request to index one immutable repository checkout."""

    repository_root: str
    expected_commit: str
    languages: Tuple[str, ...] = ("c", "cpp")
    include_paths: Tuple[str, ...] = ()
    exclude_paths: Tuple[str, ...] = ()
    max_source_files: int = 50_000
    max_source_bytes: int = 2_000_000_000
    schema_version: str = SECURITY_CONTRACT_SCHEMA_VERSION

    def __post_init__(self) -> None:
        _require_supported_schema(self.schema_version)
        if not str(self.repository_root).strip():
            raise ValueError("repository_root is required")
        if not str(self.expected_commit).strip():
            raise ValueError("expected_commit is required")
        languages = tuple(str(value).strip().lower() for value in self.languages)
        if not languages or any(value not in {"c", "cpp"} for value in languages):
            raise ValueError("languages must contain only c or cpp")
        if len(languages) != len(set(languages)):
            raise ValueError("languages contains duplicate values")
        object.__setattr__(self, "languages", languages)
        object.__setattr__(
            self,
            "include_paths",
            tuple(_relative_path(value, "include_paths") for value in self.include_paths),
        )
        object.__setattr__(
            self,
            "exclude_paths",
            tuple(_relative_path(value, "exclude_paths") for value in self.exclude_paths),
        )
        _positive_int(self.max_source_files, "max_source_files")
        _positive_int(self.max_source_bytes, "max_source_bytes")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "repository_root": self.repository_root,
            "expected_commit": self.expected_commit,
            "languages": list(self.languages),
            "include_paths": list(self.include_paths),
            "exclude_paths": list(self.exclude_paths),
            "max_source_files": self.max_source_files,
            "max_source_bytes": self.max_source_bytes,
            "schema_version": self.schema_version,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "IndexRequest":
        if "schema_version" not in value:
            raise ValueError("IndexRequest schema_version is required")
        return cls(
            repository_root=str(value["repository_root"]),
            expected_commit=str(value["expected_commit"]),
            languages=tuple(str(item) for item in value.get("languages", ("c", "cpp"))),
            include_paths=tuple(str(item) for item in value.get("include_paths", ())),
            exclude_paths=tuple(str(item) for item in value.get("exclude_paths", ())),
            max_source_files=int(value.get("max_source_files", 50_000)),
            max_source_bytes=int(value.get("max_source_bytes", 2_000_000_000)),
            schema_version=str(value["schema_version"]),
        )


@dataclass(frozen=True)
class IndexManifest:
    """Identity and provenance for an immutable provider index."""

    index_id: str
    provider: str
    provider_version: str
    repository_identity: str
    source_commit: str
    source_snapshot_hash: str
    artifact_hash: str
    image_digest: str = ""
    metadata: Dict[str, Any] = field(default_factory=dict)
    schema_version: str = SECURITY_CONTRACT_SCHEMA_VERSION

    def __post_init__(self) -> None:
        _require_supported_schema(self.schema_version)
        for name in (
            "index_id",
            "provider",
            "provider_version",
            "repository_identity",
            "source_commit",
            "source_snapshot_hash",
            "artifact_hash",
        ):
            if not str(getattr(self, name)).strip():
                raise ValueError("IndexManifest {} is required".format(name))
        _canonical_json(self.metadata)
        if self.index_id != _stable_id("idx", self._identity_payload()):
            raise ValueError("IndexManifest index_id does not match manifest contents")

    def _identity_payload(self) -> Dict[str, Any]:
        return {
            "provider": self.provider,
            "provider_version": self.provider_version,
            "repository_identity": self.repository_identity,
            "source_commit": self.source_commit,
            "source_snapshot_hash": self.source_snapshot_hash,
            "artifact_hash": self.artifact_hash,
            "image_digest": self.image_digest,
            "metadata": dict(self.metadata),
            "schema_version": self.schema_version,
        }

    @classmethod
    def create(
        cls,
        *,
        provider: str,
        provider_version: str,
        repository_identity: str,
        source_commit: str,
        source_snapshot_hash: str,
        artifact_hash: str,
        image_digest: str = "",
        metadata: Mapping[str, Any] | None = None,
        schema_version: str = SECURITY_CONTRACT_SCHEMA_VERSION,
    ) -> "IndexManifest":
        payload = {
            "provider": str(provider),
            "provider_version": str(provider_version),
            "repository_identity": str(repository_identity),
            "source_commit": str(source_commit),
            "source_snapshot_hash": str(source_snapshot_hash),
            "artifact_hash": str(artifact_hash),
            "image_digest": str(image_digest),
            "metadata": dict(metadata or {}),
            "schema_version": str(schema_version),
        }
        return cls(index_id=_stable_id("idx", payload), **payload)

    def to_dict(self) -> Dict[str, Any]:
        return {"index_id": self.index_id, **self._identity_payload()}

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "IndexManifest":
        if "schema_version" not in value:
            raise ValueError("IndexManifest schema_version is required")
        return cls(
            index_id=str(value["index_id"]),
            provider=str(value["provider"]),
            provider_version=str(value["provider_version"]),
            repository_identity=str(value["repository_identity"]),
            source_commit=str(value["source_commit"]),
            source_snapshot_hash=str(value["source_snapshot_hash"]),
            artifact_hash=str(value["artifact_hash"]),
            image_digest=str(value.get("image_digest", "")),
            metadata=dict(value.get("metadata", {})),
            schema_version=str(value["schema_version"]),
        )


@dataclass(frozen=True)
class SecurityQuery:
    """An allowlisted and resource-bounded provider query."""

    query_id: str
    index_id: str
    kind: str
    arguments: Dict[str, Any] = field(default_factory=dict)
    max_results: int = 100
    max_depth: int = 5
    schema_version: str = SECURITY_CONTRACT_SCHEMA_VERSION

    def __post_init__(self) -> None:
        _require_supported_schema(self.schema_version)
        if not self.index_id:
            raise ValueError("SecurityQuery index_id is required")
        if self.kind not in SUPPORTED_QUERY_KINDS:
            raise ValueError("unsupported query kind: {}".format(self.kind))
        if not isinstance(self.arguments, dict) or any(
            not isinstance(key, str) for key in self.arguments
        ):
            raise ValueError("SecurityQuery arguments must be a JSON-compatible object")
        _canonical_json(self.arguments)
        _positive_int(self.max_results, "max_results", maximum=MAX_QUERY_RESULTS)
        _positive_int(self.max_depth, "max_depth", maximum=MAX_QUERY_DEPTH)
        if self.query_id != _stable_id("qry", self._identity_payload()):
            raise ValueError("SecurityQuery query_id does not match query contents")

    def _identity_payload(self) -> Dict[str, Any]:
        return {
            "index_id": self.index_id,
            "kind": self.kind,
            "arguments": dict(self.arguments),
            "max_results": self.max_results,
            "max_depth": self.max_depth,
            "schema_version": self.schema_version,
        }

    @classmethod
    def create(
        cls,
        *,
        index_id: str,
        kind: str,
        arguments: Mapping[str, Any] | None = None,
        max_results: int = 100,
        max_depth: int = 5,
        schema_version: str = SECURITY_CONTRACT_SCHEMA_VERSION,
    ) -> "SecurityQuery":
        payload = {
            "index_id": str(index_id),
            "kind": str(kind),
            "arguments": dict(arguments or {}),
            "max_results": max_results,
            "max_depth": max_depth,
            "schema_version": str(schema_version),
        }
        return cls(query_id=_stable_id("qry", payload), **payload)

    def to_dict(self) -> Dict[str, Any]:
        return {"query_id": self.query_id, **self._identity_payload()}

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SecurityQuery":
        if "schema_version" not in value:
            raise ValueError("SecurityQuery schema_version is required")
        return cls(
            query_id=str(value["query_id"]),
            index_id=str(value["index_id"]),
            kind=str(value["kind"]),
            arguments=dict(value.get("arguments", {})),
            max_results=int(value.get("max_results", 100)),
            max_depth=int(value.get("max_depth", 5)),
            schema_version=str(value["schema_version"]),
        )


@dataclass(frozen=True)
class SourceSpan:
    """A repository-confined source location supporting an evidence item."""

    path: str
    start_line: int
    end_line: int
    symbol: str = ""
    schema_version: str = SECURITY_CONTRACT_SCHEMA_VERSION

    def __post_init__(self) -> None:
        _require_supported_schema(self.schema_version)
        object.__setattr__(self, "path", _relative_path(self.path))
        _positive_int(self.start_line, "start_line")
        _positive_int(self.end_line, "end_line")
        if self.end_line < self.start_line:
            raise ValueError("SourceSpan end_line must not precede start_line")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "path": self.path,
            "start_line": self.start_line,
            "end_line": self.end_line,
            "symbol": self.symbol,
            "schema_version": self.schema_version,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SourceSpan":
        if "schema_version" not in value:
            raise ValueError("SourceSpan schema_version is required")
        return cls(
            path=str(value["path"]),
            start_line=int(value["start_line"]),
            end_line=int(value["end_line"]),
            symbol=str(value.get("symbol", "")),
            schema_version=str(value["schema_version"]),
        )

@dataclass(frozen=True)
class SecurityEvidence:
    """One immutable, content-addressed answer produced by a controlled query."""

    evidence_id: str
    index_id: str
    query_id: str
    kind: str
    summary: str
    locations: Tuple[SourceSpan, ...]
    data: Dict[str, Any] = field(default_factory=dict)
    provenance: Dict[str, Any] = field(default_factory=dict)
    schema_version: str = SECURITY_CONTRACT_SCHEMA_VERSION

    def __post_init__(self) -> None:
        _require_supported_schema(self.schema_version)
        for name in ("evidence_id", "index_id", "query_id", "kind", "summary"):
            if not str(getattr(self, name)).strip():
                raise ValueError("SecurityEvidence {} is required".format(name))
        if not all(isinstance(item, SourceSpan) for item in self.locations):
            raise ValueError("SecurityEvidence locations must contain SourceSpan values")
        _canonical_json(self.data)
        _canonical_json(self.provenance)
        if self.evidence_id != _stable_id("ev", self._identity_payload()):
            raise ValueError("SecurityEvidence evidence_id does not match evidence contents")

    def _identity_payload(self) -> Dict[str, Any]:
        return {
            "index_id": self.index_id,
            "query_id": self.query_id,
            "kind": self.kind,
            "summary": self.summary,
            "locations": [item.to_dict() for item in self.locations],
            "data": dict(self.data),
            "provenance": dict(self.provenance),
            "schema_version": self.schema_version,
        }

    @classmethod
    def create(
        cls,
        *,
        index_id: str,
        query_id: str,
        kind: str,
        summary: str,
        locations: Iterable[SourceSpan] = (),
        data: Mapping[str, Any] | None = None,
        provenance: Mapping[str, Any] | None = None,
        schema_version: str = SECURITY_CONTRACT_SCHEMA_VERSION,
    ) -> "SecurityEvidence":
        payload = {
            "index_id": str(index_id),
            "query_id": str(query_id),
            "kind": str(kind),
            "summary": str(summary),
            "locations": tuple(locations),
            "data": dict(data or {}),
            "provenance": dict(provenance or {}),
            "schema_version": str(schema_version),
        }
        identity = {**payload, "locations": [item.to_dict() for item in payload["locations"]]}
        return cls(evidence_id=_stable_id("ev", identity), **payload)

    def to_dict(self) -> Dict[str, Any]:
        return {"evidence_id": self.evidence_id, **self._identity_payload()}

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SecurityEvidence":
        if "schema_version" not in value:
            raise ValueError("SecurityEvidence schema_version is required")
        return cls(
            evidence_id=str(value["evidence_id"]),
            index_id=str(value["index_id"]),
            query_id=str(value["query_id"]),
            kind=str(value["kind"]),
            summary=str(value["summary"]),
            locations=tuple(SourceSpan.from_dict(item) for item in value.get("locations", ())),
            data=dict(value.get("data", {})),
            provenance=dict(value.get("provenance", {})),
            schema_version=str(value["schema_version"]),
        )

@dataclass(frozen=True)
class EvidenceBundle:
    """The bounded evidence returned for exactly one query."""

    query: SecurityQuery
    evidence: Tuple[SecurityEvidence, ...]
    truncated: bool = False
    schema_version: str = SECURITY_CONTRACT_SCHEMA_VERSION

    def __post_init__(self) -> None:
        _require_supported_schema(self.schema_version)
        if not isinstance(self.query, SecurityQuery):
            raise ValueError("EvidenceBundle query must be a SecurityQuery")
        ids = [item.evidence_id for item in self.evidence]
        if len(ids) != len(set(ids)):
            raise ValueError("EvidenceBundle contains duplicate evidence ids")
        for item in self.evidence:
            if item.query_id != self.query.query_id or item.index_id != self.query.index_id:
                raise ValueError("EvidenceBundle evidence does not belong to its query")
        if len(self.evidence) > self.query.max_results:
            raise ValueError("EvidenceBundle exceeds query max_results")

    @property
    def evidence_ids(self) -> Tuple[str, ...]:
        return tuple(item.evidence_id for item in self.evidence)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "query": self.query.to_dict(),
            "evidence": [item.to_dict() for item in self.evidence],
            "truncated": self.truncated,
            "schema_version": self.schema_version,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "EvidenceBundle":
        if "schema_version" not in value:
            raise ValueError("EvidenceBundle schema_version is required")
        return cls(
            query=SecurityQuery.from_dict(value["query"]),
            evidence=tuple(SecurityEvidence.from_dict(item) for item in value.get("evidence", ())),
            truncated=bool(value.get("truncated", False)),
            schema_version=str(value["schema_version"]),
        )


@dataclass(frozen=True)
class SecurityConclusion:
    """A verdict whose supporting evidence ids are explicit."""

    verdict: str
    rationale: str
    evidence_ids: Tuple[str, ...] = ()
    schema_version: str = SECURITY_CONTRACT_SCHEMA_VERSION

    def __post_init__(self) -> None:
        _require_supported_schema(self.schema_version)
        if self.verdict not in SUPPORTED_VERDICTS:
            raise ValueError("unsupported security verdict: {}".format(self.verdict))
        if not self.rationale.strip():
            raise ValueError("SecurityConclusion rationale is required")
        evidence_ids = _string_tuple(self.evidence_ids, "evidence_ids")
        object.__setattr__(self, "evidence_ids", evidence_ids)
        if self.verdict != "inconclusive" and not evidence_ids:
            raise ValueError("a definite SecurityConclusion requires evidence")

    def to_dict(self) -> Dict[str, Any]:
        return {
            "verdict": self.verdict,
            "rationale": self.rationale,
            "evidence_ids": list(self.evidence_ids),
            "schema_version": self.schema_version,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "SecurityConclusion":
        if "schema_version" not in value:
            raise ValueError("SecurityConclusion schema_version is required")
        return cls(
            verdict=str(value["verdict"]),
            rationale=str(value["rationale"]),
            evidence_ids=tuple(str(item) for item in value.get("evidence_ids", ())),
            schema_version=str(value["schema_version"]),
        )
