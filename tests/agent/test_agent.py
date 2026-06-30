from __future__ import annotations

import json
from pathlib import Path

from agent.agent import ToolCallingAgent, extract_keywords
from agent.knowledge_store import KnowledgeStore
from pipeline.run_offline_pipeline import run_offline_pipeline


def _write_corpus(tmp_path: Path) -> tuple[Path, Path]:
    input_root = tmp_path / "input"
    frag_dir = input_root / "fragments"
    docs_dir = input_root / "expert_docs"
    frag_dir.mkdir(parents=True, exist_ok=True)
    docs_dir.mkdir(parents=True, exist_ok=True)

    (frag_dir / "frags.jsonl").write_text(
        json.dumps(
            {
                "fragment_id": "frag-1",
                "source_type": "commit_diff",
                "source_ref": "repo#1",
                "text": "ArkUI async callback fired after node freed, add ref to avoid use-after-free",
                "created_at": "2026-06-29T00:00:00Z",
            }
        )
        + "\n",
        encoding="utf-8",
    )

    (docs_dir / "ace.md").write_text(
        "# ArkUI Security\n"
        "ArkUI ACE Engine handles JS to native rendering.\n\n"
        "## Constraint\n"
        "ArkUI NAPI must validate parameter length and type before native sink.\n\n"
        "## Principle\n"
        "Hold native object references during async tasks to prevent use-after-free.\n\n"
        "## Case\n"
        "Async scroll callback accessed freed native node and crashed.\n\n"
        "## Process\n"
        "Audit every JS native boundary and async callback lifecycle.\n",
        encoding="utf-8",
    )
    return frag_dir, docs_dir


def _build_kb(tmp_path: Path) -> Path:
    frag_dir, docs_dir = _write_corpus(tmp_path)
    output_root = tmp_path / "output"
    run_offline_pipeline(
        mode="both",
        fragments_path=frag_dir,
        docs_path=docs_dir,
        output_root=output_root,
    )
    return output_root


# --------------------------------------------------------------------------- #
# keyword extraction
# --------------------------------------------------------------------------- #

def test_extract_keywords_detects_subsystems() -> None:
    assert "ArkUI" in extract_keywords("How does ArkUI prevent use-after-free?")
    assert "DSoftBus" in extract_keywords("DSoftBus 未授权设备连接如何防?")
    assert "UserIAM" in extract_keywords("UserIAM challenge replay attack")
    assert "graphic" in extract_keywords("graphic buffer overflow in render service")
    assert extract_keywords("generic performance question") == []


# --------------------------------------------------------------------------- #
# Case 1 : no knowledge base
# --------------------------------------------------------------------------- #

def test_agent_without_kb_is_ungrounded() -> None:
    agent = ToolCallingAgent(store=None, backend="mock")
    result = agent.run("ArkUI 如何防止 use-after-free?")

    assert result.tools_available == []
    assert result.tool_calls == []
    assert result.grounded is False
    assert result.citations == []
    assert "no" in result.answer.lower() or "cannot" in result.answer.lower()


# --------------------------------------------------------------------------- #
# Case 2 : with knowledge base
# --------------------------------------------------------------------------- #

def test_agent_with_kb_calls_tools_and_grounds(tmp_path: Path) -> None:
    store = KnowledgeStore(_build_kb(tmp_path))
    assert not store.is_empty()

    agent = ToolCallingAgent(store=store, backend="mock")
    result = agent.run("ArkUI 如何防止异步回调 use-after-free?")

    assert result.tools_available == ["query_rules", "query_cases", "query_rag"]
    assert len(result.tool_calls) == 3
    assert {c.name for c in result.tool_calls} == {"query_rules", "query_cases", "query_rag"}
    assert result.grounded is True
    assert result.citations
    # the answer must reference retrieved artifacts
    assert any(cid.startswith("rule-") for cid in result.citations) or any(
        cid.startswith("case-") for cid in result.citations
    )


def test_case2_more_grounded_than_case1(tmp_path: Path) -> None:
    store = KnowledgeStore(_build_kb(tmp_path))
    case1 = ToolCallingAgent(store=None, backend="mock").run("ArkUI use-after-free?")
    case2 = ToolCallingAgent(store=store, backend="mock").run("ArkUI use-after-free?")

    assert len(case2.tool_calls) > len(case1.tool_calls)
    assert len(case2.citations) > len(case1.citations)
    assert case1.grounded is False
    assert case2.grounded is True


def test_agent_with_empty_kb_is_ungrounded(tmp_path: Path) -> None:
    (tmp_path / "kb").mkdir(parents=True, exist_ok=True)
    (tmp_path / "doc").mkdir(parents=True, exist_ok=True)
    store = KnowledgeStore(tmp_path)
    assert store.is_empty()

    result = ToolCallingAgent(store=store, backend="mock").run("ArkUI use-after-free?")
    assert result.grounded is False
    assert result.tool_calls == []


def test_agent_llm_backend_without_endpoint_raises() -> None:
    # No real network call: missing endpoint must raise before any HTTP attempt.
    agent = ToolCallingAgent(store=None, backend="llm")
    try:
        agent.run("anything")
    except ValueError:
        return
    raise AssertionError("llm backend without base_url/model should raise ValueError")
