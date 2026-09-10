"""Provider boundary for security code intelligence backends."""

from __future__ import annotations

from typing import Protocol, runtime_checkable

from .security_contracts import EvidenceBundle, IndexManifest, IndexRequest, SecurityQuery


class SecurityProviderError(RuntimeError):
    """Base error raised by security code intelligence providers."""


class IndexNotFoundError(SecurityProviderError):
    """Raised when a query references an unknown immutable index."""


class UnsupportedQueryError(SecurityProviderError):
    """Raised when a backend cannot implement an allowlisted query kind."""


@runtime_checkable
class SecurityCodeProvider(Protocol):
    """Minimal structural interface shared by Joern and test providers."""

    provider_name: str
    provider_version: str

    def index(self, request: IndexRequest) -> IndexManifest:
        """Build or load an immutable index for the requested checkout."""

    def query(self, query: SecurityQuery) -> EvidenceBundle:
        """Run one controlled query and return content-addressed evidence."""
