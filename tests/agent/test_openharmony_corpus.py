from __future__ import annotations

from pathlib import Path

import pytest

from agent.knowledge_store import KnowledgeStore
from pipeline.run_offline_pipeline import run_offline_pipeline

PROJECT_ROOT = Path(__file__).resolve().parents[2]
OH_FRAGMENTS = PROJECT_ROOT / "tests" / "fixtures" / "legacy" / "input" / "fragments" / "openharmony_fragments.jsonl"
OH_DOCS = PROJECT_ROOT / "tests" / "fixtures" / "legacy" / "input" / "expert_docs" / "openharmony"


@pytest.fixture(scope="module")
def oh_kb(tmp_path_factory) -> Path:
    output_root = tmp_path_factory.mktemp("oh_kb")
    run_offline_pipeline(
        mode="both",
        fragments_path=OH_FRAGMENTS,
        docs_path=OH_DOCS,
        output_root=output_root,
    )
    return output_root


def test_openharmony_corpus_inputs_exist() -> None:
    """Guard: the committed OpenHarmony corpus must be present."""
    assert OH_FRAGMENTS.exists(), f"missing corpus: {OH_FRAGMENTS}"
    assert OH_DOCS.is_dir() and any(OH_DOCS.glob("*.md")), f"missing docs: {OH_DOCS}"


def test_openharmony_kb_has_four_subsystems(oh_kb: Path) -> None:
    result = run_offline_pipeline(
        mode="both",
        fragments_path=OH_FRAGMENTS,
        docs_path=OH_DOCS,
        output_root=oh_kb / "_rerun",
    )
    assert result["docs"] == 4
    assert result["fragments"] == 12
    assert result["rules"] >= 4
    assert result["cases"] >= 4
    assert result["vectors"] >= 4


def test_openharmony_rules_are_subsystem_specific(oh_kb: Path) -> None:
    store = KnowledgeStore(oh_kb)
    descriptions = " ".join(str(r.get("description", "")) + str(r.get("title", "")) for r in store.rules)
    for token in ["ArkUI", "DSoftBus", "graphic", "UserIAM"]:
        assert token in descriptions, f"rule library missing {token} content"


def test_openharmony_cases_carry_source_text(oh_kb: Path) -> None:
    store = KnowledgeStore(oh_kb)
    joined = " ".join(str(c.get("source_text", "")) for c in store.cases)
    assert "use-after-free" in joined or "认证" in joined or "未授权" in joined
    # every real (non pattern-derived) case should carry source_text
    real_cases = [c for c in store.cases if str(c.get("case_id", "")).startswith("case-")]
    assert real_cases
    assert all(c.get("source_text") for c in real_cases)


def test_openharmony_rag_has_vectors_with_text(oh_kb: Path) -> None:
    store = KnowledgeStore(oh_kb)
    assert store.vectors
    results = store.query_rag("ArkUI async callback use-after-free", top_k=3)
    assert results
    assert any(r.get("chunk_text") for r in results)


def test_openharmony_agent_grounds_on_real_kb(oh_kb: Path) -> None:
    from agent.agent import ToolCallingAgent

    store = KnowledgeStore(oh_kb)
    agent = ToolCallingAgent(store=store, backend="mock")
    result = agent.run("DSoftBus 如何防止未授权设备连接和重放攻击?")

    assert result.grounded is True
    assert result.tool_calls
    # should cite at least one rule or case
    assert any(cid.startswith(("rule-", "case-")) for cid in result.citations)
