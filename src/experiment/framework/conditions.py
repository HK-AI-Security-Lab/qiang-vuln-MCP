"""Pre-registered capability conditions used by every Harness experiment."""

from __future__ import annotations

from dataclasses import dataclass


@dataclass(frozen=True)
class Condition:
    condition_id: str
    allowed_tools: tuple[str, ...]
    routing_mode: str | None = None

    @classmethod
    def by_id(cls, condition_id: str) -> "Condition":
        for condition in CONDITIONS:
            if condition.condition_id == condition_id:
                return condition
        raise ValueError("unknown experiment condition: {}".format(condition_id))


CONDITIONS = (
    Condition("C0", ("read_source_file",)),
    Condition("C1", ("read_source_file", "read_function", "get_call_graph")),
    Condition("C2", ("read_source_file", "search_knowledge", "get_knowledge_card")),
    Condition("C3", ("read_source_file", "retrieve_for_state"), routing_mode="ungated"),
    Condition("C4", ("read_source_file", "retrieve_for_state"), routing_mode="gated"),
)
