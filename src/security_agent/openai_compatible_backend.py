"""Chat Completions tool-calling backend for third-party OpenAI-compatible APIs."""

from __future__ import annotations

import json
from typing import Any, Iterable, Mapping

from code_knowledge.security_contracts import SecurityConclusion

from .model_loop import AgentProtocolError, AgentState, ToolCall
from .openai_backend import OpenAIResponsesSecurityBackend, _item_value
from .tool_gateway import ToolDefinition


class OpenAICompatibleChatSecurityBackend(OpenAIResponsesSecurityBackend):
    """Use the widely supported Chat Completions function-call shape."""

    def __init__(
        self,
        *,
        tool_names: Iterable[str] | None = None,
        tool_definitions: Iterable[ToolDefinition | Mapping[str, Any]] | None = None,
        model: str,
        client: Any | None = None,
        max_observation_chars: int = 30_000,
        receipt_mode: str = "audit_enforced",
        receipt_repair_attempts: int = 1,
        request_timeout_seconds: float = 90.0,
        transport_retries: int = 1,
    ) -> None:
        super().__init__(
            tool_names=tool_names,
            tool_definitions=tool_definitions,
            model=model,
            client=client,
            max_observation_chars=max_observation_chars,
            receipt_mode=receipt_mode,
            request_timeout_seconds=request_timeout_seconds,
            transport_retries=transport_retries,
        )
        if receipt_repair_attempts not in (0, 1):
            raise ValueError("receipt_repair_attempts must be 0 or 1")
        self.receipt_repair_attempts = receipt_repair_attempts

    def decide(self, state: AgentState) -> ToolCall | SecurityConclusion:
        messages = [
            {
                "role": "system",
                "content": (
                    "You are a defensive source-code security investigator. Select exactly one tool per round. "
                    "Document knowledge proposes hypotheses, but code evidence must verify a vulnerable or protected verdict. "
                    "Search returns previews; read a relevant document section before relying on it. "
                    "Do not treat version metadata as an exclusion rule. Every tool call must include the "
                    "complete schema_version 1.0 decision receipt using only the supplied intent/effect enums; "
                    "keep intent_detail and expected_signal to one short sentence. previous_observation_effect "
                    "must be initial only when is_initial_turn is true, and must never be initial otherwise. "
                    "Finish with submit_security_conclusion and cite only evidence_ids observed in this run."
                ),
            },
            {"role": "user", "content": self._state_input(state)},
        ]
        for attempt in range(self.receipt_repair_attempts + 1):
            response = self.client.chat.completions.create(
                model=self.model,
                messages=messages,
                tools=self._chat_tools(),
                tool_choice="required",
            )
            try:
                return self._parse_response(response, state)
            except AgentProtocolError as exc:
                repairable = any(
                    marker in str(exc)
                    for marker in (
                        "invalid decision receipt",
                        "compatible API response did not contain a tool call",
                        "compatible API returned no choices",
                    )
                )
                if attempt >= self.receipt_repair_attempts or not repairable:
                    raise
                messages.append(
                    {
                        "role": "user",
                        "content": (
                            "The previous response violated the required tool protocol: {}. "
                            "Return exactly one corrected function call. If the investigation is complete, "
                            "call submit_security_conclusion; otherwise call one investigation tool."
                        ).format(str(exc)[:300]),
                    }
                )
        raise AgentProtocolError("receipt repair exhausted")

    def _parse_response(
        self,
        response: Any,
        state: AgentState,
    ) -> ToolCall | SecurityConclusion:
        choices = _item_value(response, "choices", ())
        if not choices:
            raise AgentProtocolError("compatible API returned no choices")
        message = _item_value(choices[0], "message")
        calls = _item_value(message, "tool_calls", ())
        if not calls:
            raise AgentProtocolError("compatible API response did not contain a tool call")
        function = _item_value(calls[0], "function")
        name = str(_item_value(function, "name", ""))
        raw_arguments = _item_value(function, "arguments", "{}")
        arguments = (
            json.loads(raw_arguments)
            if isinstance(raw_arguments, str)
            else dict(raw_arguments)
        )
        if name == "submit_security_conclusion":
            return SecurityConclusion(
                verdict=str(arguments["verdict"]),
                rationale=str(arguments["rationale"]),
                evidence_ids=tuple(
                    str(value) for value in arguments.get("evidence_ids", ())
                ),
            )
        if name not in self.tool_names:
            raise AgentProtocolError("model selected an unavailable tool")
        return self._tool_call(name, arguments, is_initial=not state.steps)

    def _chat_tools(self) -> list[dict[str, Any]]:
        tools = []
        for tool in self._tools(strict=False):
            function: dict[str, Any] = {
                "name": tool["name"],
                "description": tool["description"],
                "parameters": tool["parameters"],
            }
            # Third-party OpenAI-compatible APIs frequently reject the optional
            # strict extension even when they implement standard tool calling.
            tools.append({"type": "function", "function": function})
        return tools