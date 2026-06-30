from __future__ import annotations

from tests.helpers import dataclass_field_names, require_dataclass


def test_all_contract_dataclasses_exist() -> None:
    names = [
        "HistoricalFragment",
        "ExpertDocument",
        "ClueCard",
        "GenericPattern",
        "DangerPatternEntry",
        "SemanticChunk",
        "ClassifiedChunk",
        "StructuredRule",
        "VulnCaseCard",
        "VectorRecord",
    ]
    for name in names:
        require_dataclass("pipeline.contracts", name)


def test_historical_fragment_required_fields() -> None:
    cls = require_dataclass("pipeline.contracts", "HistoricalFragment")
    expected = {"fragment_id", "source_type", "source_ref", "text", "created_at"}
    assert expected.issubset(set(dataclass_field_names(cls)))


def test_expert_document_required_fields() -> None:
    cls = require_dataclass("pipeline.contracts", "ExpertDocument")
    expected = {"doc_id", "title", "path", "content"}
    assert expected.issubset(set(dataclass_field_names(cls)))


def test_rule_contract_has_requirement_level() -> None:
    cls = require_dataclass("pipeline.contracts", "StructuredRule")
    expected = {"rule_id", "title", "scope", "condition", "requirement", "violation_risk"}
    assert expected.issubset(set(dataclass_field_names(cls)))


def test_vector_contract_has_embedding_and_metadata() -> None:
    cls = require_dataclass("pipeline.contracts", "VectorRecord")
    expected = {"vector_id", "chunk_id", "embedding", "metadata"}
    assert expected.issubset(set(dataclass_field_names(cls)))
