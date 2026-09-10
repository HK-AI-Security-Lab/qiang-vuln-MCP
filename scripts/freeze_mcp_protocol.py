"""Generate or verify the immutable DIG MCP protocol 1.1 manifest."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path
from typing import Any, Sequence


ROOT = Path(__file__).resolve().parents[1]
SRC = ROOT / "src"
while str(SRC) in sys.path:
    sys.path.remove(str(SRC))
sys.path.insert(0, str(SRC))

from dig_mcp_gateway import (
    ERROR_CODES,
    ERROR_PROTOCOL_VERSION,
    ERROR_REQUIRED_FIELDS,
    EVIDENCE_PROTOCOL_VERSION,
    EVIDENCE_REQUIRED_FIELDS,
    TOOL_PROTOCOL_VERSION,
    TOOL_RESULT_REQUIRED_FIELDS,
)
from document_knowledge_mcp import (
    DOCUMENT_TOOL_DEFINITIONS,
)
from security_code_mcp import (
    SECURITY_CODE_TOOL_DEFINITIONS,
)


DEFAULT_OUTPUT = ROOT / "src" / "dig_mcp_gateway" / "contracts" / "v1.5.json"


def build_manifest() -> dict[str, Any]:
    return {
        "schema_version": "1.5",
        "release_status": "frozen",
        "packages": {
            "dig-mcp-gateway": "2.1.0",
            "dig-security-code-mcp": "2.1.0",
            "dig-document-knowledge-mcp": "1.3.1",
        },
        "protocols": {
            "tool_result": TOOL_PROTOCOL_VERSION,
            "error": ERROR_PROTOCOL_VERSION,
            "evidence": EVIDENCE_PROTOCOL_VERSION,
        },
        "tool_result": {
            "required_fields": list(TOOL_RESULT_REQUIRED_FIELDS),
            "optional_observability_fields": [
                "schema_version",
                "request_id",
                "parent_request_id",
                "agent_run_id",
                "operation",
                "arguments_digest",
                "status",
                "evidence_refs",
                "provenance",
                "duration_ms",
            ],
            "observability_statuses": [
                "ok",
                "invalid_request",
                "budget_exhausted",
                "backend_error",
                "partial",
            ],
            "invariants": [
                "ok=true requires error=null",
                "ok=false requires result=null and a structured error",
            ],
        },
        "error": {
            "required_fields": list(ERROR_REQUIRED_FIELDS),
            "codes": list(ERROR_CODES),
        },
        "evidence": {
            "required_fields": list(EVIDENCE_REQUIRED_FIELDS),
            "id_prefixes": ["ev_", "doc_ev_"],
        },
        "servers": {
            "dig-security-code-mcp": {
                "tools": list(SECURITY_CODE_TOOL_DEFINITIONS),
                "error_codes": [
                    "invalid_input",
                    "provider_failure",
                    "internal_error",
                ],
            },
            "dig-document-knowledge-mcp": {
                "tools": list(DOCUMENT_TOOL_DEFINITIONS),
                "error_codes": ["invalid_input"],
            },
        },
    }


def encoded_manifest() -> str:
    return json.dumps(build_manifest(), ensure_ascii=False, sort_keys=True, indent=2) + "\n"


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT)
    parser.add_argument(
        "--write",
        action="store_true",
        help="create a missing frozen manifest; existing manifests are never overwritten",
    )
    args = parser.parse_args(argv)
    expected = encoded_manifest()
    if args.write:
        if args.output.exists():
            if args.output.read_text(encoding="utf-8") != expected:
                raise SystemExit(
                    "refusing to overwrite a frozen protocol manifest; bump the protocol version and choose a new output path"
                )
            print("protocol manifest already frozen: {}".format(args.output))
            return
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(expected, encoding="utf-8")
        print("protocol manifest frozen: {}".format(args.output))
        return
    if not args.output.is_file():
        raise SystemExit("protocol manifest is missing: {}".format(args.output))
    if args.output.read_text(encoding="utf-8") != expected:
        raise SystemExit(
            "protocol drift detected; publish a compatible new protocol/version instead of editing an immutable manifest in place"
        )
    print("protocol manifest is current: {}".format(args.output))


if __name__ == "__main__":
    main()
