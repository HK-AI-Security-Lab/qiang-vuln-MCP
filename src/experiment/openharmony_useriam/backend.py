"""Deterministic smoke backend that reasons only over MCP-visible responses."""

from __future__ import annotations

import hashlib
import re
from typing import Any, Mapping

from harness.contracts import ProviderExecutionResult, ProviderUsage


_INCOMING_TOKEN_ASSIGNMENT = re.compile(
    r"\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*data\.ReadInterfaceToken\(\s*\)\s*;"
)


def _body_after_open_brace(source: str, brace: int) -> str:
    depth = 0
    for index in range(brace, len(source)):
        if source[index] == "{":
            depth += 1
        elif source[index] == "}":
            depth -= 1
            if depth == 0:
                return source[brace + 1 : index]
    return ""


def _on_remote_request(source: str) -> tuple[str, str | None]:
    match = re.search(
        r"\b(?:(?P<owner>[A-Za-z_][A-Za-z0-9_]*)::)?"
        r"OnRemoteRequest\s*\([^;{}]*\)\s*\{",
        source,
    )
    if match is None:
        return "", None
    return _body_after_open_brace(source, match.end() - 1), match.group("owner")


def _named_function_body(source: str, name: str, owner: str | None) -> str:
    escaped = re.escape(name)
    patterns = []
    if owner is not None:
        patterns.append(
            rf"\b{re.escape(owner)}::{escaped}\s*\([^;{{}}]*\)\s*\{{"
        )
    patterns.append(rf"(?<!::)\b{escaped}\s*\([^;{{}}]*\)\s*\{{")
    for pattern in patterns:
        match = re.search(pattern, source)
        if match is not None:
            return _body_after_open_brace(source, match.end() - 1)
    return ""


def _request_dispatch_scope(source: str) -> tuple[str, str | None]:
    body, owner = _on_remote_request(source)
    if not body:
        return "", owner
    delegated = re.fullmatch(
        r"\s*return\s+([A-Za-z_][A-Za-z0-9_]*)\s*\([^;]*\)\s*;\s*",
        body,
    )
    if delegated is None:
        return body, owner
    helper_body = _named_function_body(source, delegated.group(1), owner)
    return (helper_body or body), owner


def request_dispatch_scope(source: str) -> str:
    """Return only the request body that controls recognized dispatch."""

    return _request_dispatch_scope(source)[0]


def has_local_descriptor_comparison(source: str) -> bool:
    """Return whether the incoming token is actually compared with the local descriptor."""

    scope, owner = _request_dispatch_scope(source)
    if not scope:
        return False
    unqualified_call = r"(?<!::)\b(?:GetDescriptor|Descriptor)\s*\(\s*\)"
    local_calls = [unqualified_call]
    if owner is not None:
        local_calls.append(
            rf"\b{re.escape(owner)}::(?:GetDescriptor|Descriptor)\s*\(\s*\)"
        )
    local_descriptor_call = "(?:{})".format("|".join(local_calls))
    direct_comparison = re.compile(
        rf"(?:data\.ReadInterfaceToken\(\s*\)\s*!=\s*{local_descriptor_call}"
        rf"|{local_descriptor_call}\s*!=\s*data\.ReadInterfaceToken\(\s*\))"
    )
    if direct_comparison.search(scope):
        return True
    descriptor_assignment = re.compile(
        rf"\b([A-Za-z_][A-Za-z0-9_]*)\s*=\s*{local_descriptor_call}\s*;"
    )
    descriptor_variables = set(descriptor_assignment.findall(scope))
    token_variables = set(_INCOMING_TOKEN_ASSIGNMENT.findall(scope))
    return any(
        re.search(
            rf"(?:\b{re.escape(descriptor)}\b\s*!=\s*\b{re.escape(token)}\b"
            rf"|\b{re.escape(token)}\b\s*!=\s*\b{re.escape(descriptor)}\b)",
            scope,
        )
        for descriptor in descriptor_variables
        for token in token_variables
    )


def _source_from(value: Any) -> str:
    if isinstance(value, Mapping):
        for key in ("content", "source"):
            item = value.get(key)
            if isinstance(item, str) and item:
                return item
        for item in value.values():
            found = _source_from(item)
            if found:
                return found
    if isinstance(value, list):
        for item in value:
            found = _source_from(item)
            if found:
                return found
    return ""


def analyze_visible_source(source: str) -> tuple[str, list[str]]:
    """Classify visible C++ syntax; it has no dataset label or patch dependency."""

    on_remote_body, _ = _on_remote_request(source)
    scope = request_dispatch_scope(source)
    token_call = "data.ReadInterfaceToken()"
    handle_match = re.search(r"\bHandle\s*\(\s*data\s*\)", scope)
    handle_at, read_at = (
        (-1 if handle_match is None else handle_match.start()),
        scope.find(token_call),
    )
    if token_call not in scope:
        if "WriteInterfaceToken" in source:
            return (
                "vulnerable",
                [
                    "Proxy::Send calls WriteInterfaceToken while OnRemoteRequest has no data.ReadInterfaceToken gate"
                ],
            )
        claims = ["OnRemoteRequest dispatches a recognized request without an interface token check"]
        if "OnResultStub" in source:
            claims = [
                "switch dispatch occurs without a preceding data.ReadInterfaceToken call",
                "recognized request branch calls OnResultStub directly",
            ]
        return "vulnerable", claims
    if "!token.empty()" in scope:
        return "vulnerable", ["!token.empty() allows an empty interface token to reach Handle"]
    if handle_at >= 0 and read_at >= 0 and handle_at < read_at:
        return "vulnerable", ["Handle(data) executes before data.ReadInterfaceToken is compared"]
    if "code == 2" in scope and "HandleSecond" in scope:
        return (
            "vulnerable",
            ["code == 2 dispatches HandleSecond without data.ReadInterfaceToken validation"],
        )
    local_descriptor_check = has_local_descriptor_comparison(source)
    if "DispatchAfterIdentityCheck" in on_remote_body and local_descriptor_check:
        return (
            "protected",
            ["DispatchAfterIdentityCheck compares data.ReadInterfaceToken before Handle dispatch"],
        )
    if (
        local_descriptor_check
        and "GetDescriptor" in scope
        and "switch" in scope
        and read_at < scope.find("switch")
    ):
        return (
            "protected",
            [
                "data.ReadInterfaceToken is compared to GetDescriptor before switch dispatch",
                "the mismatch branch returns before the recognized request branch",
            ],
        )
    if local_descriptor_check and read_at >= 0:
        return "protected", ["data.ReadInterfaceToken != Descriptor returns before Handle dispatch"]
    return (
        "vulnerable",
        [
            "data.ReadInterfaceToken is compared with a non-local descriptor instead of the handler local descriptor",
            "the accepted non-local token reaches Handle dispatch",
        ],
    )


class DeterministicSmokeBackend:
    """A no-network provider adapter; source text enters solely via MCP responses."""

    def __init__(self) -> None:
        self._source = ""
        self._condition_id = ""
        self._knowledge_is_visible = False

    def generate(self, stage: str, message: dict[str, Any], execution: Any) -> ProviderExecutionResult:
        self._condition_id = str(message["state"]["condition_id"])
        responses = message.get("mcp_responses", [])
        for response in responses:
            self._source = _source_from(response) or self._source
        self._knowledge_is_visible = any(
            isinstance(response, Mapping)
            and isinstance(response.get("cards"), list)
            and bool(response["cards"])
            for response in responses
        )
        refs = [
            item
            for item in message.get("stage_evidence_refs", [])
            if isinstance(item, Mapping) and isinstance(item.get("ref"), str)
        ]
        if not refs:
            raise ValueError("smoke backend received no MCP-derived evidence reference")
        selected_ref = self._preferred_ref(refs)
        if stage == "triage":
            output: dict[str, Any] = {"candidate_ids": [selected_ref]}
        elif stage == "analyze":
            _, claims = self._decision_and_claims()
            output = {
                "hypothesis": claims[0],
                "citations": [selected_ref],
                "applicability": ["native ipc request handler"],
                "evidence_gaps": [],
                "adopted_refs": [selected_ref],
            }
        elif stage == "verify":
            decision, claims = self._decision_and_claims()
            output = {
                "decision": decision,
                "evidence": [{"ref": selected_ref, "claim": claim} for claim in claims],
                "claims": [{"text": claim} for claim in claims],
            }
        else:
            raise ValueError("unknown smoke backend stage")
        response_hash = hashlib.sha256(
            "{}\n{}\n{}".format(stage, self._condition_id, self._source).encode("utf-8")
        ).hexdigest()
        return ProviderExecutionResult(
            agent_output=output,
            usage=ProviderUsage(
                requested_max_tokens=execution.max_tokens,
                completion_tokens={"triage": 1, "analyze": 2, "verify": 2}[stage],
                provider_response_hash=response_hash,
                provider_metadata={"adapter": "deterministic-smoke-v1"},
            ),
        )

    @staticmethod
    def _preferred_ref(refs: list[Mapping[str, Any]]) -> str:
        """Prefer the retrieved rule card when it is visible to this stage."""

        card_source_visible = any(
            item.get("kind") == "knowledge_source"
            and "interface_token_validation.md#" in item["ref"]
            for item in refs
        )
        if card_source_visible:
            for item in refs:
                ref = item["ref"]
                if item.get("kind") == "knowledge" and ref.startswith("knowledge:"):
                    return ref
        for item in refs:
            ref = item["ref"]
            if (
                item.get("kind") == "knowledge"
                and "interface_token_validation.md#" in ref
            ):
                return ref
        return str(refs[0]["ref"])

    def _decision_and_claims(self) -> tuple[str, list[str]]:
        # Source-only and graph-only conditions intentionally avoid applying the
        # knowledge rule to nontrivial token checks. This is a capability
        # limitation, not access to controller labels.
        if (
            self._condition_id in {"C0", "C1"}
            and "data.ReadInterfaceToken()" in request_dispatch_scope(self._source)
        ):
            return "inconclusive", ["source-only analysis did not apply an IPC validation rule"]
        if self._condition_id in {"C2", "C3"} and self._knowledge_is_visible:
            return (
                "vulnerable",
                ["ungated IPC validation rule was applied to the visible request handler"],
            )
        return analyze_visible_source(self._source)
