"""Minimal contracts shipped by the hierarchical document product."""

from __future__ import annotations

import base64
from dataclasses import dataclass, field
from datetime import datetime, timezone
from hashlib import sha256
from typing import Any, Dict, List, Optional, Tuple


SCHEMA_VERSION = "1.0"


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
            not isinstance(port, int)
            or isinstance(port, bool)
            or not 1 <= port <= 65535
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
        value: Dict[str, Any] = {
            "schema_version": self.schema_version,
            "url": self.url,
            "parent_url": self.parent_url,
            "depth": self.depth,
            "status_code": self.status_code,
            "headers": dict(self.headers),
            "content_hash": self.content_hash,
            "fetch_metadata": dict(self.fetch_metadata),
        }
        if raw_content_path is not None:
            value["raw_content_path"] = raw_content_path
        return value


@dataclass
class CrawlResult:
    snapshots: List[SourceSnapshot] = field(default_factory=list)
    failures: List[Dict[str, Any]] = field(default_factory=list)
    blocked_urls: List[str] = field(default_factory=list)
    skipped_unchanged: List[Dict[str, str]] = field(default_factory=list)
    page_limit_reached: bool = False
    schema_version: str = SCHEMA_VERSION
