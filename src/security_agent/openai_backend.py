"""Optional Responses API backend that lets the model select MCP tools."""

from __future__ import annotations

import copy
import json
from typing import Any, Iterable, Mapping

from code_knowledge.security_contracts import SecurityConclusion

from .model_loop import AgentProtocolError, AgentState, ToolCall
from .tool_gateway import ToolDefinition, coerce_tool_definitions
from .receipt import (
    DECISION_INTENTS,
    DECISION_RECEIPT_SCHEMA_VERSION,
    MAX_DEPENDENT_EVIDENCE_IDS,
    MAX_EXPECTED_SIGNAL_CHARS,
    MAX_INTENT_DETAIL_CHARS,
    OBSERVATION_EFFECTS,
    DecisionReceipt,
    DecisionReceiptError,
)


_TOOL_SCHEMAS: dict[str, dict[str, Any]] = {
    "find_symbols": {
        "pattern": {"type": "string"},
        "path": {"type": "string"},
        "max_results": {"type": "integer", "minimum": 1, "maximum": 500},
    },
    "read_symbol": {"symbol": {"type": "string"}, "max_results": {"type": "integer"}},
    "get_call_graph": {
        "symbol": {"type": "string"},
        "direction": {"type": "string", "enum": ["forward", "reverse"]},
        "max_depth": {"type": "integer", "minimum": 1, "maximum": 20},
        "max_results": {"type": "integer", "minimum": 1, "maximum": 500},
    },
    "get_control_flow": {
        "symbol": {"type": "string"},
        "max_depth": {"type": "integer", "minimum": 1, "maximum": 20},
        "max_results": {"type": "integer", "minimum": 1, "maximum": 500},
    },
    "get_data_flow": {
        "source": {"type": "string"},
        "sink": {"type": "string"},
        "max_depth": {"type": "integer", "minimum": 1, "maximum": 20},
        "max_results": {"type": "integer", "minimum": 1, "maximum": 500},
    },
    "get_evidence": {"evidence_id": {"type": "string"}},
    "get_index_manifest": {},
    "search_documents": {
        "query": {"type": "string"},
        "top_k": {"type": "integer", "minimum": 1, "maximum": 20},
        "version_hint": {"type": "string"},
    },
    "read_document_section": {
        "section_id": {"type": "string"},
        "offset": {"type": "integer", "minimum": 0},
        "max_chars": {"type": "integer", "minimum": 1, "maximum": 24000},
    },
    "get_document_outline": {"document_id": {"type": "string"}},
}

_REQUIRED: dict[str, tuple[str, ...]] = {
    "find_symbols": ("pattern",),
    "read_symbol": ("symbol",),
    "get_call_graph": ("symbol",),
    "get_control_flow": ("symbol",),
    "get_data_flow": ("source", "sink"),
    "get_evidence": ("evidence_id",),
    "search_documents": ("query",),
    "read_document_section": ("section_id",),
    "get_document_outline": ("document_id",),
}

_TOOL_DESCRIPTIONS = {
    "find_symbols": "Find code symbols by pattern; optionally restrict to a repository-relative path.",
    "read_symbol": "Read bounded static-analysis evidence for one symbol.",
    "get_call_graph": "Inspect callers or callees of a symbol.",
    "get_control_flow": "Inspect ordered control-flow evidence for a symbol.",
    "get_data_flow": "Inspect bounded source-to-sink data-flow evidence.",
    "get_evidence": "Read one previously observed code evidence item by ID.",
    "get_index_manifest": "Read immutable code-index provenance.",
    "search_documents": "Search architecture, security, installation, and versioned docs; returns previews and section IDs.",
    "read_document_section": "Read a relevant parent document section, with bounded pagination.",
    "get_document_outline": "List the section hierarchy for one document.",
}


_RECEIPT_PROPERTIES: dict[str, dict[str, Any]] = {
    "schema_version": {
        "type": "string",
        "const": DECISION_RECEIPT_SCHEMA_VERSION,
    },
    "intent": {
        "type": "string",
        "enum": list(DECISION_INTENTS),
        "description": "Machine-readable reason category for selecting this tool.",
    },
    "intent_detail": {
        "type": "string",
        "maxLength": MAX_INTENT_DETAIL_CHARS,
        "description": "One short sentence explaining why this is the next action.",
    },
    "expected_signal": {
        "type": "string",
        "maxLength": MAX_EXPECTED_SIGNAL_CHARS,
        "description": "One short sentence describing the supporting or refuting signal sought.",
    },
    "previous_observation_effect": {
        "type": "string",
        "enum": list(OBSERVATION_EFFECTS),
        "description": "Categorized effect of the previous tool observation.",
    },
    "dependent_evidence_ids": {
        "type": "array",
        "items": {"type": "string", "minLength": 1},
        "maxItems": MAX_DEPENDENT_EVIDENCE_IDS,
        "uniqueItems": True,
        "description": "Previously observed evidence IDs used to choose this action.",
    },
}
_RECEIPT_REQUIRED = tuple(_RECEIPT_PROPERTIES)
_RECEIPT_ARGUMENTS = frozenset(_RECEIPT_PROPERTIES)


def _item_value(item: Any, name: str, default: Any = None) -> Any:
    if isinstance(item, Mapping):
        return item.get(name, default)
    return getattr(item, name, default)


class OpenAIResponsesSecurityBackend:
    """Return exactly one next tool call or evidence-backed conclusion per round."""

    def __init__(
        self,
        *,
        tool_names: Iterable[str] | None = None,
        tool_definitions: Iterable[ToolDefinition | Mapping[str, Any]] | None = None,
        model: str = "gpt-5.6-terra",
        reasoning_effort: str = "medium",
        client: Any | None = None,
        max_observation_chars: int = 30_000,
        receipt_mode: str = "audit_enforced",
        request_timeout_seconds: float = 90.0,
        transport_retries: int = 1,
    ) -> None:
        if tool_names is not None and tool_definitions is not None:
            raise ValueError("provide tool_names or tool_definitions, not both")
        if tool_definitions is not None:
            definitions = coerce_tool_definitions(tool_definitions)
        else:
            definitions = tuple(
                self._legacy_tool_definition(str(name))
                for name in (tool_names or ())
            )
        self.configure_tools(definitions)
        if client is None:
            try:
                from openai import OpenAI
            except ImportError as exc:
                raise RuntimeError("install the optional 'dig[llm]' dependency") from exc
            client = OpenAI(timeout=request_timeout_seconds, max_retries=transport_retries)
        self.client = client
        self.model = model
        self.reasoning_effort = reasoning_effort
        self.max_observation_chars = max_observation_chars
        if request_timeout_seconds <= 0 or transport_retries not in (0, 1):
            raise ValueError("request timeout must be positive and transport_retries must be 0 or 1")
        self.request_timeout_seconds = request_timeout_seconds
        self.transport_retries = transport_retries
        if receipt_mode not in ("audit_enforced", "best_effort"):
            raise ValueError("receipt_mode must be audit_enforced or best_effort")
        self.receipt_mode = receipt_mode

    @staticmethod
    def _legacy_tool_definition(name: str) -> ToolDefinition:
        properties = copy.deepcopy(_TOOL_SCHEMAS.get(name, {}))
        return ToolDefinition(
            name=name,
            description=_TOOL_DESCRIPTIONS.get(
                name, "Tool discovered without a detailed MCP description."
            ),
            input_schema={
                "type": "object",
                "properties": properties,
                "required": list(_REQUIRED.get(name, ())),
                "additionalProperties": name not in _TOOL_SCHEMAS,
            },
        )

    def configure_tools(
        self,
        definitions: Iterable[ToolDefinition | Mapping[str, Any]],
    ) -> None:
        normalized = coerce_tool_definitions(definitions)
        if not normalized:
            raise ValueError("at least one MCP tool is required")
        if any(tool.name == "submit_security_conclusion" for tool in normalized):
            raise ValueError("MCP server cannot shadow submit_security_conclusion")
        self.tool_definitions = normalized
        self._tool_definitions = {tool.name: tool for tool in normalized}
        self.tool_names = tuple(tool.name for tool in normalized)

    def decide(self, state: AgentState) -> ToolCall | SecurityConclusion:
        response = self.client.responses.create(
            model=self.model,
            instructions=(
                "You are a defensive source-code security investigator. Select one tool per round. "
                "Document knowledge proposes hypotheses, but code evidence must verify a vulnerable or protected verdict. "
                "Search returns previews; read the relevant document section before relying on it. "
                "Do not assume version metadata excludes a document unless code evidence confirms inapplicability. "
                "For every tool call emit the complete schema_version 1.0 decision receipt. Keep intent_detail "
                "and expected_signal to one short sentence; use only the supplied intent/effect enums and only "
                "previously observed dependent_evidence_ids. This is a declared decision receipt, not hidden "
                "reasoning. Finish only with submit_security_conclusion and cite only observed evidence_ids."
            ),
            input=self._state_input(state),
            tools=self._tools(),
            tool_choice="required",
            reasoning={"effort": self.reasoning_effort},
            max_output_tokens=2048,
        )
        for item in _item_value(response, "output", ()):
            if _item_value(item, "type") != "function_call":
                continue
            name = str(_item_value(item, "name", ""))
            raw_arguments = _item_value(item, "arguments", "{}")
            arguments = json.loads(raw_arguments) if isinstance(raw_arguments, str) else dict(raw_arguments)
            if name == "submit_security_conclusion":
                return SecurityConclusion(
                    verdict=str(arguments["verdict"]),
                    rationale=str(arguments["rationale"]),
                    evidence_ids=tuple(str(value) for value in arguments.get("evidence_ids", ())),
                )
            if name not in self.tool_names:
                raise AgentProtocolError("model selected an unavailable tool")
            return self._tool_call(name, arguments, is_initial=not state.steps)
        raise AgentProtocolError("model response did not contain a function call")

    def _state_input(self, state: AgentState) -> str:
        steps = []
        for step in state.steps:
            response = json.dumps(step.response, ensure_ascii=False, sort_keys=True)
            if len(response) > self.max_observation_chars:
                response = response[: self.max_observation_chars] + "…[bounded]"
            steps.append(
                {
                    "sequence": step.sequence,
                    "tool": step.action.name,
                    "arguments": dict(step.action.arguments),
                    "decision_receipt": step.action.receipt.to_dict(),
                    "observation": response,
                }
            )
        return json.dumps(
            {
                "task": state.task.instruction,
                "is_initial_turn": not bool(state.steps),
                "steps": steps,
                "observed_evidence_ids": list(state.evidence_ids),
            },
            ensure_ascii=False,
            sort_keys=True,
        )

    def _tool_call(
        self,
        name: str,
        arguments: Mapping[str, Any],
        *,
        is_initial: bool,
    ) -> ToolCall:
        values = dict(arguments)
        receipt_values = {
            field_name: values.pop(field_name, None)
            for field_name in _RECEIPT_ARGUMENTS
        }
        try:
            receipt = DecisionReceipt.from_mapping(
                receipt_values, is_initial=is_initial
            )
        except (DecisionReceiptError, TypeError, ValueError) as exc:
            if self.receipt_mode == "audit_enforced":
                raise AgentProtocolError(
                    "invalid decision receipt: {}".format(exc)
                ) from exc
            receipt = DecisionReceipt.uninstrumented(str(exc))
        tool_arguments = {
            key: value for key, value in values.items() if value is not None
        }
        return ToolCall(name=name, arguments=tool_arguments, receipt=receipt)

    def _tool_parameters(self, name: str, *, strict: bool) -> dict[str, Any]:
        definition = self._tool_definitions[name]
        source = copy.deepcopy(dict(definition.input_schema))
        raw_properties = source.get("properties", {})
        properties = (
            dict(raw_properties) if isinstance(raw_properties, Mapping) else {}
        )
        required_value = source.get("required", ())
        required_tool_fields = {
            str(value)
            for value in required_value
            if isinstance(value, str)
        } if isinstance(required_value, (list, tuple, set)) else set()
        properties.update(copy.deepcopy(_RECEIPT_PROPERTIES))
        extras = {
            key: value
            for key, value in source.items()
            if key not in {"type", "properties", "required", "additionalProperties"}
        }
        if not strict:
            return {
                **extras,
                "type": "object",
                "properties": properties,
                "required": [
                    *sorted(required_tool_fields),
                    *_RECEIPT_REQUIRED,
                ],
                "additionalProperties": bool(
                    source.get("additionalProperties", False)
                ),
            }
        strict_properties: dict[str, Any] = {}
        for field_name, field_schema in properties.items():
            if field_name in _RECEIPT_ARGUMENTS or field_name in required_tool_fields:
                strict_properties[field_name] = field_schema
            else:
                strict_properties[field_name] = {
                    "anyOf": [field_schema, {"type": "null"}]
                }
        return {
            **extras,
            "type": "object",
            "properties": strict_properties,
            "required": list(strict_properties),
            "additionalProperties": False,
        }

    def _tools(self, *, strict: bool = True) -> list[dict[str, Any]]:
        tools = []
        for name in self.tool_names:
            tools.append(
                {
                    "type": "function",
                    "name": name,
                    "description": self._tool_definitions[name].description,
                    "parameters": self._tool_parameters(name, strict=strict),
                    "strict": strict,
                }
            )
        tools.append(
            {
                "type": "function",
                "name": "submit_security_conclusion",
                "description": "Finish with a verdict supported by evidence observed in this run.",
                "parameters": {
                    "type": "object",
                    "properties": {
                        "verdict": {"type": "string", "enum": ["vulnerable", "protected", "inconclusive"]},
                        "rationale": {"type": "string"},
                        "evidence_ids": {"type": "array", "items": {"type": "string"}},
                    },
                    "required": ["verdict", "rationale", "evidence_ids"],
                    "additionalProperties": False,
                },
                "strict": True,
            }
        )
        return tools
