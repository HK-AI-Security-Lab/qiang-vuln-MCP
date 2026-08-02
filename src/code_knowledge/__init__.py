"""Versioned static C/C++ code knowledge contracts and OpenAnt adapter."""

from .contracts import CODE_GRAPH_SCHEMA_VERSION, SCHEMA_VERSION, CallEdge, CodeEntity, CodeGraph
from .openant import OpenAntAdapter, OpenAntRunner, ProviderError, SubprocessOpenAntRunner
from .readonly import (
    CodeIndexLimits,
    GitCommandRunner,
    ReadOnlyCheckoutError,
    ReadOnlyCheckoutResult,
    SubprocessGitCommandRunner,
    TrustedParserRunner,
    validate_and_index_readonly_checkout,
)
from .source_access import SourceRootViolation, read_source_file, resolve_source_path
from .store import CodeGraphStore

__all__ = [
    "SCHEMA_VERSION",
    "CODE_GRAPH_SCHEMA_VERSION",
    "CallEdge",
    "CodeEntity",
    "CodeGraph",
    "CodeGraphStore",
    "CodeIndexLimits",
    "GitCommandRunner",
    "OpenAntAdapter",
    "OpenAntRunner",
    "ProviderError",
    "ReadOnlyCheckoutError",
    "ReadOnlyCheckoutResult",
    "SourceRootViolation",
    "SubprocessGitCommandRunner",
    "SubprocessOpenAntRunner",
    "TrustedParserRunner",
    "read_source_file",
    "resolve_source_path",
    "validate_and_index_readonly_checkout",
]
