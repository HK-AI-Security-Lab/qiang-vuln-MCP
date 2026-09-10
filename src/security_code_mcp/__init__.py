"""Controlled MCP facade for security code intelligence providers."""

__version__ = "2.0.0"

from .service import (
    SECURITY_CODE_TOOL_DEFINITIONS,
    SecurityCodeMcpService,
    SecurityMcpContext,
)

__all__ = [
    "SECURITY_CODE_TOOL_DEFINITIONS",
    "SecurityCodeMcpService",
    "SecurityMcpContext",
    "__version__",
]
