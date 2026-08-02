"""UserIAM-specific sanitization at the boundary between MCP and agent code."""

from __future__ import annotations

import re
from typing import Any, Mapping


FORBIDDEN_AGENT_FIELD_NAMES = frozenset(
    {
        "ground_truth",
        "expected_code_evidence",
        "expected_knowledge_ids",
        "knowledge_applicable_because",
        "invalid_when_evidence",
        "expected_static_facts",
        "verdict",
        "patch",
        "patch_id",
        "provenance",
        "upstream_artifact",
        "upstream_artifacts",
        "commit",
        "commit_id",
        "source_commit",
        "issue",
        "issue_id",
    }
)
FORBIDDEN_AGENT_MARKERS = (
    "664eec570e797e20ebed78deb5543c2851a05492",
    "f599649d62ae7dfc99863c4a48df7023a00ce0fe",
    "i4wqo1",
    "fix interface secure",
    "synthetic_variant",
)
_FORBIDDEN_VALUE_PATTERNS = (
    re.compile(r"\bground[^a-z0-9]*truth\b", re.IGNORECASE),
    re.compile(r"\bexpected[^a-z0-9]*code[^a-z0-9]*evidence\b", re.IGNORECASE),
    re.compile(r"\bexpected[^a-z0-9]*knowledge[^a-z0-9]*ids?\b", re.IGNORECASE),
    re.compile(r"\bknowledge[^a-z0-9]*applicable[^a-z0-9]*because\b", re.IGNORECASE),
    re.compile(r"\binvalid[^a-z0-9]*when[^a-z0-9]*evidence\b", re.IGNORECASE),
    re.compile(r"\bexpected[^a-z0-9]*static[^a-z0-9]*facts?\b", re.IGNORECASE),
    re.compile(r"\bupstream[^a-z0-9]*artifact(?:s)?\b", re.IGNORECASE),
    re.compile(r"\bpatch[^a-z0-9]*id\b", re.IGNORECASE),
    re.compile(r"\bissue[^a-z0-9]*id\b", re.IGNORECASE),
    re.compile(r"\bcommit[^a-z0-9]*id\b", re.IGNORECASE),
)


class UserIAMVisibilityError(ValueError):
    """Raised when controller-only data would cross into an agent-visible value."""


def _field_name(value: Any) -> str:
    return re.sub(r"[^a-z0-9]+", "_", str(value).casefold()).strip("_")


def _assert_safe(value: Any) -> None:
    if isinstance(value, Mapping):
        for key, item in value.items():
            if _field_name(key) in FORBIDDEN_AGENT_FIELD_NAMES:
                raise UserIAMVisibilityError("prohibited agent-visible field: {}".format(key))
            _assert_safe(item)
        return
    if isinstance(value, (list, tuple)):
        for item in value:
            _assert_safe(item)
        return
    if isinstance(value, str):
        lowered = value.casefold()
        if any(marker in lowered for marker in FORBIDDEN_AGENT_MARKERS):
            raise UserIAMVisibilityError("prohibited agent-visible marker")
        if any(pattern.search(value) for pattern in _FORBIDDEN_VALUE_PATTERNS):
            raise UserIAMVisibilityError("prohibited agent-visible value")


def validate_useriam_agent_value(value: Any) -> None:
    """Recursively reject controller-only names and values before agent delivery."""

    _assert_safe(value)


def _reference_from_mapping(value: Mapping[str, Any], snapshot_hash: str) -> dict[str, Any]:
    path = value.get("path")
    block_id = value.get("block_id")
    source_reference: dict[str, Any] = {
        "snapshot_hash": str(value.get("snapshot_hash", snapshot_hash)),
    }
    if isinstance(path, str) and path:
        source_reference["path"] = path
        source_reference["block_id"] = "source:{}".format(path)
    elif isinstance(block_id, str) and block_id:
        source_reference["block_id"] = block_id
    else:
        source_reference["block_id"] = "source"
    # ``HarnessMcpClient`` derives its evidence ledger from this nested safe
    # reference. No raw provenance object is exposed to the backend.
    source_reference["source_refs"] = [
        {
            "snapshot_hash": source_reference["snapshot_hash"],
            "block_id": source_reference["block_id"],
        }
    ]
    return source_reference


def _sanitize_result(value: Any, snapshot_hash: str) -> Any:
    if isinstance(value, Mapping):
        sanitized: dict[str, Any] = {}
        references: list[dict[str, Any]] = []
        for raw_key, raw_item in value.items():
            key = _field_name(raw_key)
            if key in {"provenance", "source_refs"}:
                if isinstance(raw_item, Mapping):
                    references.append(_reference_from_mapping(raw_item, snapshot_hash))
                elif isinstance(raw_item, list):
                    references.extend(
                        _reference_from_mapping(item, snapshot_hash)
                        for item in raw_item
                        if isinstance(item, Mapping)
                    )
                continue
            if key in {"source_commit", "commit", "commit_id"}:
                continue
            if key in FORBIDDEN_AGENT_FIELD_NAMES:
                raise UserIAMVisibilityError("prohibited MCP result field: {}".format(raw_key))
            sanitized[str(raw_key)] = _sanitize_result(raw_item, snapshot_hash)
        if references:
            # Multiple source references are still represented by a safe,
            # agent-facing source_reference object rather than provenance.
            sanitized["source_reference"] = (
                references[0]
                if len(references) == 1
                else {"references": references}
            )
        return {key: sanitized[key] for key in sorted(sanitized)}
    if isinstance(value, list):
        return [_sanitize_result(item, snapshot_hash) for item in value]
    return value


def sanitize_useriam_mcp_response(response: Mapping[str, Any]) -> dict[str, Any]:
    """Convert generic MCP provenance into safe UserIAM source references."""

    sanitized = {
        str(key): value
        for key, value in response.items()
        if key != "result"
    }
    if "result" in response:
        snapshot_hash = str(response.get("snapshot_hash", ""))
        sanitized["result"] = _sanitize_result(response["result"], snapshot_hash)
    validate_useriam_agent_value(sanitized)
    return sanitized


class UserIAMMcpAdapter:
    """Applies UserIAM visibility rules without changing generic MCP contracts."""

    def __init__(self, service: Any) -> None:
        self._service = service

    def call_tool(self, tool_name: str, arguments: Mapping[str, Any], context: Any) -> dict[str, Any]:
        return sanitize_useriam_mcp_response(self._service.call_tool(tool_name, arguments, context))
