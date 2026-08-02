"""Versioned, JSON-serializable contracts for offline knowledge ingestion."""

from __future__ import annotations

import base64
from dataclasses import asdict, dataclass, field, is_dataclass
from datetime import datetime, timezone
from hashlib import sha256
from typing import Any, Dict, List, Optional, Tuple


SCHEMA_VERSION = "1.0"


def jsonable(value: Any) -> Any:
    """Return a recursively JSON-serializable representation."""
    if is_dataclass(value):
        return jsonable(asdict(value))
    if isinstance(value, bytes):
        return {
            "encoding": "base64",
            "data": base64.b64encode(value).decode("ascii"),
        }
    if isinstance(value, dict):
        return {str(key): jsonable(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [jsonable(item) for item in value]
    return value


@dataclass(frozen=True)
class CrawlPolicy:
    allowed_host: str
    allowed_path_prefixes: Tuple[str, ...]
    max_depth: int = 2
    max_pages: int = 100
    max_response_bytes: int = 1_000_000
    robots_policy: str = "allow_all"
    max_retries: int = 0
    retry_delay_seconds: float = 0.0
    fetch_timeout_seconds: float = 10.0
    allowed_schemes: Tuple[str, ...] = ("http", "https")
    allow_ports: Tuple[int, ...] = ()
    schema_version: str = SCHEMA_VERSION

    def __post_init__(self) -> None:
        if not self.allowed_host:
            raise ValueError("allowed_host is required")
        if not self.allowed_path_prefixes:
            raise ValueError("at least one allowed path prefix is required")
        if self.max_depth < 0 or self.max_pages < 1 or self.max_response_bytes < 1:
            raise ValueError("crawl limits must be positive")
        if self.robots_policy not in {"allow_all", "require_allow", "deny_all"}:
            raise ValueError("robots_policy must be allow_all, require_allow, or deny_all")
        if self.max_retries < 0 or self.retry_delay_seconds < 0:
            raise ValueError("retry limits must not be negative")
        if self.fetch_timeout_seconds <= 0:
            raise ValueError("fetch_timeout_seconds must be positive")
        if any(
            not isinstance(port, int) or isinstance(port, bool) or not 1 <= port <= 65535
            for port in self.allow_ports
        ):
            raise ValueError("allow_ports must contain valid TCP port numbers")


@dataclass(frozen=True)
class FetchResponse:
    url: str
    status_code: int
    headers: Dict[str, str]
    body: bytes
    schema_version: str = SCHEMA_VERSION


@dataclass(frozen=True)
class SourceSpan:
    start: int
    end: int
    schema_version: str = SCHEMA_VERSION


@dataclass(frozen=True)
class SourceSnapshot:
    url: str
    parent_url: Optional[str]
    depth: int
    status_code: int
    headers: Dict[str, str]
    raw_content_base64: str
    content_hash: str
    captured_at: str
    fetch_metadata: Dict[str, Any] = field(default_factory=dict)
    schema_version: str = SCHEMA_VERSION

    @classmethod
    def create(
        cls,
        *,
        url: str,
        parent_url: Optional[str],
        depth: int,
        status_code: int,
        headers: Dict[str, str],
        raw_content: bytes,
        fetch_metadata: Optional[Dict[str, Any]] = None,
    ) -> "SourceSnapshot":
        return cls(
            url=url,
            parent_url=parent_url,
            depth=depth,
            status_code=status_code,
            headers=dict(headers),
            raw_content_base64=base64.b64encode(raw_content).decode("ascii"),
            content_hash=sha256(raw_content).hexdigest(),
            captured_at=datetime.now(timezone.utc).isoformat(),
            fetch_metadata=dict(fetch_metadata or {}),
        )

    @property
    def raw_content(self) -> bytes:
        return base64.b64decode(self.raw_content_base64.encode("ascii"))

    @property
    def raw_bytes(self) -> bytes:
        return self.raw_content

    @property
    def raw_text(self) -> str:
        return self.raw_content.decode("utf-8", errors="replace")

    def to_dict(self, *, raw_content_path: Optional[str] = None) -> Dict[str, Any]:
        value = {
            "schema_version": self.schema_version,
            "url": self.url,
            "parent_url": self.parent_url,
            "depth": self.depth,
            "status_code": self.status_code,
            "headers": dict(self.headers),
            "content_hash": self.content_hash,
            "fetch_metadata": jsonable(self.fetch_metadata),
        }
        if raw_content_path is not None:
            value["raw_content_path"] = raw_content_path
        return value


@dataclass(frozen=True)
class StructuralBlock:
    block_id: str
    snapshot_hash: str
    block_type: str
    heading_path: Tuple[str, ...]
    text: str
    source_span: SourceSpan
    schema_version: str = SCHEMA_VERSION


@dataclass(frozen=True)
class SourceReference:
    snapshot_hash: str
    block_id: str
    schema_version: str = SCHEMA_VERSION


@dataclass(frozen=True)
class CandidateKnowledgeCard:
    statement: str
    knowledge_type: str
    applicability: List[str]
    invalid_when: List[str]
    evidence_required: List[str]
    recommended_actions: List[str]
    source_refs: List[SourceReference]
    source_snapshot_hash: str
    confidence: float
    confidence_valid: bool
    model_id: str
    prompt_id: str
    prompt_hash: str
    raw_payload: Any
    schema_version: str = SCHEMA_VERSION


@dataclass(frozen=True)
class CanonicalKnowledgeCard:
    card_id: str
    statement: str
    knowledge_type: str
    applicability: List[str]
    invalid_when: List[str]
    evidence_required: List[str]
    recommended_actions: List[str]
    source_refs: List[SourceReference]
    confidence: float
    model_id: str
    prompt_id: str
    prompt_hash: str
    quality_status: str = "accepted"
    schema_version: str = SCHEMA_VERSION

    @classmethod
    def from_dict(cls, value: Dict[str, Any]) -> "CanonicalKnowledgeCard":
        return cls(
            card_id=str(value["card_id"]),
            statement=str(value["statement"]),
            knowledge_type=str(value["knowledge_type"]),
            applicability=list(value.get("applicability", [])),
            invalid_when=list(value.get("invalid_when", [])),
            evidence_required=list(value.get("evidence_required", [])),
            recommended_actions=list(value.get("recommended_actions", [])),
            source_refs=[
                SourceReference(
                    snapshot_hash=str(reference["snapshot_hash"]),
                    block_id=str(reference["block_id"]),
                    schema_version=str(reference.get("schema_version", SCHEMA_VERSION)),
                )
                for reference in value.get("source_refs", [])
            ],
            confidence=float(value.get("confidence", 0.0)),
            model_id=str(value.get("model_id", "")),
            prompt_id=str(value.get("prompt_id", "")),
            prompt_hash=str(value.get("prompt_hash", "")),
            quality_status=str(value.get("quality_status", "accepted")),
            schema_version=str(value.get("schema_version", SCHEMA_VERSION)),
        )


@dataclass(frozen=True)
class QualityRecord:
    candidate: CandidateKnowledgeCard
    reasons: List[str]
    quality_status: str
    schema_version: str = SCHEMA_VERSION


@dataclass
class QualityReport:
    accepted: List[CanonicalKnowledgeCard] = field(default_factory=list)
    rejected: List[QualityRecord] = field(default_factory=list)
    quarantine: List[QualityRecord] = field(default_factory=list)
    schema_version: str = SCHEMA_VERSION


@dataclass
class CrawlResult:
    snapshots: List[SourceSnapshot] = field(default_factory=list)
    failures: List[Dict[str, Any]] = field(default_factory=list)
    blocked_urls: List[str] = field(default_factory=list)
    skipped_unchanged: List[Dict[str, str]] = field(default_factory=list)
    page_limit_reached: bool = False
    schema_version: str = SCHEMA_VERSION
