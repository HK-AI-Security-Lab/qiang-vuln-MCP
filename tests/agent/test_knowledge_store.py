from __future__ import annotations

import json
from pathlib import Path

from agent.knowledge_store import KnowledgeStore


def _write_synthetic_kb(root: Path) -> Path:
    (root / "kb").mkdir(parents=True, exist_ok=True)
    (root / "doc").mkdir(parents=True, exist_ok=True)

    (root / "kb" / "rules.yaml").write_text(
        '- rule_id: rule-001\n'
        '  title: "ArkUI NAPI constraint"\n'
        '  scope:\n'
        '    language: [generic]\n'
        '  condition: external_input_before_sink\n'
        '  requirement: must\n'
        '  violation_risk: high\n'
        '  description: "ArkUI NAPI must validate JS param length"\n'
        '- rule_id: rule-002\n'
        '  title: "DSoftBus auth constraint"\n'
        '  scope:\n'
        '    language: [generic]\n'
        '  condition: external_input_before_sink\n'
        '  requirement: must\n'
        '  violation_risk: high\n'
        '  description: "DSoftBus must authenticate device before connection"\n',
        encoding="utf-8",
    )

    (root / "kb" / "case_cards.jsonl").write_text(
        json.dumps(
            {
                "case_id": "case-001",
                "trigger_condition": "async callback after free",
                "root_cause": "missing ref count",
                "fix": "hold ref during async task",
                "exclude_conditions": ["callback cancelled"],
                "source_text": "ArkUI async scroll callback use-after-free on freed native node",
            },
            ensure_ascii=False,
        )
        + "\n"
        + json.dumps(
            {
                "case_id": "case-002",
                "trigger_condition": "replay challenge",
                "root_cause": "challenge reused",
                "fix": "single use challenge",
                "exclude_conditions": ["new session"],
                "source_text": "UserIAM challenge replay caused auth bypass",
            },
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )

    (root / "kb" / "rag_vectors.jsonl").write_text(
        json.dumps(
            {
                "vector_id": "vec-001",
                "chunk_id": "chk-001",
                "embedding": [0.1, 0.2, 0.3, 0.4],
                "metadata": {"knowledge_type": "principle", "doc_id": "doc-001",
                             "section": "Principle", "embedding_provider": "hash",
                             "embedding_model": "sha256-4"},
            },
            ensure_ascii=False,
        )
        + "\n"
        + json.dumps(
            {
                "vector_id": "vec-002",
                "chunk_id": "chk-002",
                "embedding": [0.9, 0.8, 0.7, 0.6],
                "metadata": {"knowledge_type": "process", "doc_id": "doc-001",
                             "section": "Process", "embedding_provider": "hash",
                             "embedding_model": "sha256-4"},
            },
            ensure_ascii=False,
        )
        + "\n",
        encoding="utf-8",
    )

    (root / "doc" / "classified_chunks.jsonl").write_text(
        json.dumps({"chunk_id": "chk-001", "chunk_text": "ArkUI principle: hold native ref during async"},
                   ensure_ascii=False)
        + "\n"
        + json.dumps({"chunk_id": "chk-002", "chunk_text": "DSoftBus process: audit auth stages"},
                     ensure_ascii=False)
        + "\n",
        encoding="utf-8",
    )
    return root


def test_knowledge_store_stats(tmp_path: Path) -> None:
    root = _write_synthetic_kb(tmp_path)
    store = KnowledgeStore(root)
    stats = store.stats()
    assert stats["rules"] == 2
    assert stats["cases"] == 2
    assert stats["vectors"] == 2
    assert stats["chunks"] == 2
    assert stats["vector_dim"] == 4
    assert not store.is_empty()


def test_query_rules_by_keyword(tmp_path: Path) -> None:
    store = KnowledgeStore(_write_synthetic_kb(tmp_path))
    arkui_rules = store.query_rules("ArkUI")
    assert len(arkui_rules) == 1
    assert arkui_rules[0]["rule_id"] == "rule-001"

    dsoftbus_rules = store.query_rules("DSoftBus")
    assert len(dsoftbus_rules) == 1
    assert dsoftbus_rules[0]["rule_id"] == "rule-002"

    assert len(store.query_rules(None)) == 2


def test_query_cases_by_keyword(tmp_path: Path) -> None:
    store = KnowledgeStore(_write_synthetic_kb(tmp_path))
    cases = store.query_cases("UserIAM")
    assert len(cases) == 1
    assert cases[0]["case_id"] == "case-002"
    assert "challenge" in cases[0]["source_text"]


def test_query_rag_joins_chunk_text_and_ranks(tmp_path: Path) -> None:
    store = KnowledgeStore(_write_synthetic_kb(tmp_path))
    results = store.query_rag("audit auth", top_k=5)
    assert len(results) == 2
    # every result carries joined chunk_text and a score
    for item in results:
        assert item["chunk_text"]
        assert "score" in item
    # scores are sorted descending
    scores = [item["score"] for item in results]
    assert scores == sorted(scores, reverse=True)


def test_empty_kb_is_empty(tmp_path: Path) -> None:
    (tmp_path / "kb").mkdir(parents=True, exist_ok=True)
    (tmp_path / "doc").mkdir(parents=True, exist_ok=True)
    store = KnowledgeStore(tmp_path)
    assert store.is_empty()
    assert store.stats()["rules"] == 0
    assert store.query_rag("anything") == []
