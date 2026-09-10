"""Versioned, bounded decision receipts for machine-readable agent audits."""

from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Mapping, Tuple

DECISION_RECEIPT_SCHEMA_VERSION = "1.0"
MAX_INTENT_DETAIL_CHARS = 160
MAX_EXPECTED_SIGNAL_CHARS = 200
MAX_DEPENDENT_EVIDENCE_IDS = 16

DECISION_INTENTS = (
    "search_security_requirement",
    "read_document_context",
    "locate_entry_point",
    "inspect_symbol",
    "trace_control_flow",
    "trace_data_flow",
    "verify_security_guard",
    "resolve_evidence_conflict",
    "validate_poc",
    "other",
)

OBSERVATION_EFFECTS = (
    "initial",
    "supports_hypothesis",
    "refutes_hypothesis",
    "narrows_scope",
    "no_change",
    "insufficient",
    "tool_error",
)


class DecisionReceiptError(ValueError):
    """The model emitted a receipt that is unsafe for automated analysis."""


@dataclass(frozen=True)
class DecisionReceipt:
    schema_version: str
    intent: str
    intent_detail: str
    expected_signal: str
    previous_observation_effect: str
    dependent_evidence_ids: Tuple[str, ...] = ()
    valid: bool = True
    validation_error: str = ""

    def __post_init__(self) -> None:
        object.__setattr__(
            self, "dependent_evidence_ids", tuple(self.dependent_evidence_ids)
        )
        if not self.valid:
            return
        if self.schema_version != DECISION_RECEIPT_SCHEMA_VERSION:
            raise DecisionReceiptError("unsupported decision receipt schema_version")
        if self.intent not in DECISION_INTENTS:
            raise DecisionReceiptError("unsupported decision receipt intent")
        if len(self.intent_detail) > MAX_INTENT_DETAIL_CHARS:
            raise DecisionReceiptError("intent_detail exceeds 160 characters")
        if len(self.expected_signal) > MAX_EXPECTED_SIGNAL_CHARS:
            raise DecisionReceiptError("expected_signal exceeds 200 characters")
        if self.previous_observation_effect not in OBSERVATION_EFFECTS:
            raise DecisionReceiptError("unsupported previous_observation_effect")
        ids = self.dependent_evidence_ids
        if len(ids) > MAX_DEPENDENT_EVIDENCE_IDS:
            raise DecisionReceiptError("too many dependent_evidence_ids")
        if not all(isinstance(value, str) and value for value in ids):
            raise DecisionReceiptError("dependent_evidence_ids must be non-empty strings")
        if len(set(ids)) != len(ids):
            raise DecisionReceiptError("dependent_evidence_ids must be unique")

    @classmethod
    def from_mapping(
        cls,
        value: Mapping[str, Any],
        *,
        is_initial: bool,
    ) -> "DecisionReceipt":
        required = {
            "schema_version",
            "intent",
            "intent_detail",
            "expected_signal",
            "previous_observation_effect",
            "dependent_evidence_ids",
        }
        missing = {name for name in required if name not in value or value[name] is None}
        if missing:
            raise DecisionReceiptError(
                "missing decision receipt fields: {}".format(", ".join(sorted(missing)))
            )
        ids = value["dependent_evidence_ids"]
        if not isinstance(ids, (list, tuple)):
            raise DecisionReceiptError("dependent_evidence_ids must be an array")
        receipt = cls(
            schema_version=str(value["schema_version"]),
            intent=str(value["intent"]),
            intent_detail=str(value["intent_detail"]),
            expected_signal=str(value["expected_signal"]),
            previous_observation_effect=str(value["previous_observation_effect"]),
            dependent_evidence_ids=tuple(ids),
        )
        if is_initial and receipt.previous_observation_effect != "initial":
            raise DecisionReceiptError("the first tool call must use observation effect 'initial'")
        if not is_initial and receipt.previous_observation_effect == "initial":
            raise DecisionReceiptError("later tool calls cannot use observation effect 'initial'")
        return receipt

    @classmethod
    def uninstrumented(cls, error: str = "receipt not supplied") -> "DecisionReceipt":
        return cls(
            schema_version=DECISION_RECEIPT_SCHEMA_VERSION,
            intent="other",
            intent_detail="",
            expected_signal="",
            previous_observation_effect="initial",
            valid=False,
            validation_error=error[:300],
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "intent": self.intent,
            "intent_detail": self.intent_detail,
            "expected_signal": self.expected_signal,
            "previous_observation_effect": self.previous_observation_effect,
            "dependent_evidence_ids": list(self.dependent_evidence_ids),
            "valid": self.valid,
            "validation_error": self.validation_error,
        }

