"""Frozen DIG MCP 1.x wire contracts and compatibility helpers.

Package versions follow SemVer. Wire schemas use ``major.minor``: additions
that preserve existing required fields may increment minor; removals or type
changes require a new major version.
"""

from __future__ import annotations

import json
import re
from importlib.resources import files
from typing import Any, Mapping

from .version import (
    ERROR_PROTOCOL_VERSION,
    EVIDENCE_PROTOCOL_VERSION,
    TOOL_PROTOCOL_VERSION,
)


PROTOCOL_MANIFEST_RESOURCE = "contracts/v1.5.json"
TOOL_RESULT_REQUIRED_FIELDS = (
    "protocol_version",
    "ok",
    "tool",
    "result",
    "error",
)
EVIDENCE_REQUIRED_FIELDS = (
    "schema_version",
    "evidence_id",
    "kind",
    "summary",
    "locations",
    "data",
    "provenance",
)
ERROR_REQUIRED_FIELDS = ("protocol_version", "code", "message")
ERROR_CODES = (
    "invalid_input",
    "provider_failure",
    "internal_error",
    "mcp_tool_error",
)

_VERSION = re.compile(r"^(0|[1-9][0-9]*)(?:\.(0|[1-9][0-9]*))?(?:\.(0|[1-9][0-9]*))?$")


class ProtocolCompatibilityError(ValueError):
    """Raised when a payload is not compatible with the supported major."""


def _version_parts(value: str) -> tuple[int, int, int]:
    match = _VERSION.fullmatch(str(value))
    if match is None:
        raise ProtocolCompatibilityError("version must be numeric major.minor[.patch]")
    return tuple(int(part or 0) for part in match.groups())  # type: ignore[return-value]


def is_compatible_version(actual: str, supported: str) -> bool:
    """Return whether ``actual`` belongs to the supported major version."""

    return _version_parts(actual)[0] == _version_parts(supported)[0]


def require_compatible_version(actual: str, supported: str, *, label: str) -> None:
    if not is_compatible_version(actual, supported):
        raise ProtocolCompatibilityError(
            "unsupported {} version {}; supported major is {}".format(
                label, actual, _version_parts(supported)[0]
            )
        )


def load_protocol_manifest() -> dict[str, Any]:
    resource = files("dig_mcp_gateway").joinpath(PROTOCOL_MANIFEST_RESOURCE)
    return json.loads(resource.read_text(encoding="utf-8"))


def validate_error(value: Any) -> None:
    if not isinstance(value, Mapping):
        raise ProtocolCompatibilityError("error must be an object")
    missing = [key for key in ERROR_REQUIRED_FIELDS if key not in value]
    if missing:
        raise ProtocolCompatibilityError(
            "error is missing required fields: {}".format(", ".join(missing))
        )
    require_compatible_version(
        str(value["protocol_version"]), ERROR_PROTOCOL_VERSION, label="error protocol"
    )
    code = value.get("code")
    message = value.get("message")
    if code not in ERROR_CODES:
        raise ProtocolCompatibilityError("unknown error code: {}".format(code))
    if not isinstance(message, str) or not message or len(message) > 1000:
        raise ProtocolCompatibilityError("error.message must be bounded non-empty text")


def validate_tool_result(value: Mapping[str, Any], *, expected_tool: str = "") -> None:
    missing = [key for key in TOOL_RESULT_REQUIRED_FIELDS if key not in value]
    if missing:
        raise ProtocolCompatibilityError(
            "tool result is missing required fields: {}".format(", ".join(missing))
        )
    require_compatible_version(
        str(value["protocol_version"]), TOOL_PROTOCOL_VERSION, label="tool protocol"
    )
    if type(value["ok"]) is not bool:
        raise ProtocolCompatibilityError("tool result ok must be boolean")
    if not isinstance(value["tool"], str):
        raise ProtocolCompatibilityError("tool result tool must be text")
    if expected_tool and value["tool"] != expected_tool:
        raise ProtocolCompatibilityError("tool result name does not match request")
    if value["ok"]:
        if value["error"] is not None:
            raise ProtocolCompatibilityError("successful tool result must have error=null")
    else:
        if value["result"] is not None:
            raise ProtocolCompatibilityError("failed tool result must have result=null")
        validate_error(value["error"])


def validate_evidence(value: Mapping[str, Any]) -> None:
    missing = [key for key in EVIDENCE_REQUIRED_FIELDS if key not in value]
    if missing:
        raise ProtocolCompatibilityError(
            "evidence is missing required fields: {}".format(", ".join(missing))
        )
    require_compatible_version(
        str(value["schema_version"]),
        EVIDENCE_PROTOCOL_VERSION,
        label="evidence protocol",
    )
    if not isinstance(value["evidence_id"], str) or not value["evidence_id"]:
        raise ProtocolCompatibilityError("evidence_id must be non-empty text")
    if not isinstance(value["kind"], str) or not value["kind"]:
        raise ProtocolCompatibilityError("evidence kind must be non-empty text")
    if not isinstance(value["summary"], str) or not value["summary"]:
        raise ProtocolCompatibilityError("evidence summary must be non-empty text")
    if not isinstance(value["locations"], list):
        raise ProtocolCompatibilityError("evidence locations must be an array")
    if not isinstance(value["data"], Mapping):
        raise ProtocolCompatibilityError("evidence data must be an object")
    if not isinstance(value["provenance"], Mapping):
        raise ProtocolCompatibilityError("evidence provenance must be an object")


def protocol_error(code: str, message: str) -> dict[str, str]:
    value = {
        "protocol_version": ERROR_PROTOCOL_VERSION,
        "code": code,
        "message": str(message)[:1000],
    }
    validate_error(value)
    return value


def tool_result(
    tool: str,
    *,
    ok: bool,
    result: Any = None,
    error: Mapping[str, Any] | None = None,
    **metadata: Any,
) -> dict[str, Any]:
    value = {
        "protocol_version": TOOL_PROTOCOL_VERSION,
        "ok": ok,
        "tool": tool,
        **metadata,
        "result": result,
        "error": None if error is None else dict(error),
    }
    validate_tool_result(value, expected_tool=tool)
    return value
