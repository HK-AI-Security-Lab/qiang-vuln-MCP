"""MCP-facing hierarchical document retrieval."""

__version__ = "1.3.0"

from .service import (
    DOCUMENT_TOOL_DEFINITIONS,
    DocumentKnowledgeMcpService,
    DocumentMcpContext,
)

__all__ = [
    "DOCUMENT_TOOL_DEFINITIONS",
    "DocumentKnowledgeMcpService",
    "DocumentMcpContext",
    "__version__",
]
