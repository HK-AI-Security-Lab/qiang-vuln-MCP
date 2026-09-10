from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

# Force UTF-8 stdout so Chinese/Unicode prints work on Windows consoles.
try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
except (AttributeError, ValueError):
    pass

from agent.agent import ToolCallingAgent
from agent.knowledge_store import KnowledgeStore
from pipeline.run_offline_pipeline import run_offline_pipeline

DEFAULT_QUESTION = (
    "ArkUI ACE Engine 如何防止异步回调触发时访问已释放 Native 对象导致的 use-after-free?"
)

DEFAULT_FRAGMENTS = ROOT / "tests" / "fixtures" / "legacy" / "input" / "fragments" / "openharmony_fragments.jsonl"
DEFAULT_DOCS = ROOT / "tests" / "fixtures" / "legacy" / "input" / "expert_docs" / "openharmony"
DEFAULT_KB_ROOT = ROOT / ".artifacts" / "legacy" / "openharmony"


def _ensure_kb(kb_root: Path, fragments_path: Path, docs_path: Path) -> bool:
    if (kb_root / "kb" / "rules.yaml").exists() and (kb_root / "kb" / "rag_vectors.jsonl").exists():
        return True
    if not fragments_path.exists() or not docs_path.exists():
        return False
    run_offline_pipeline(
        mode="both",
        fragments_path=fragments_path,
        docs_path=docs_path,
        output_root=kb_root,
    )
    return True


def _print_result(title: str, result) -> None:
    print(f"\n{'=' * 70}\n{title}\n{'=' * 70}")
    print(f"backend        : {result.backend}")
    print(f"tools_available: {result.tools_available}")
    print(f"tool_calls     : {[(c.name, c.args) for c in result.tool_calls]}")
    print(f"grounded       : {result.grounded}")
    print(f"citations      : {result.citations}")
    print("\n--- answer ---")
    print(result.answer)


def main() -> None:
    parser = argparse.ArgumentParser(description="Case 1 (no KB) vs Case 2 (with KB) agent demo.")
    parser.add_argument("--question", default=DEFAULT_QUESTION)
    parser.add_argument("--kb-root", default=str(DEFAULT_KB_ROOT))
    parser.add_argument("--fragments-path", default=str(DEFAULT_FRAGMENTS))
    parser.add_argument("--docs-path", default=str(DEFAULT_DOCS))
    parser.add_argument("--backend", choices=["mock", "llm"], default="mock")
    parser.add_argument("--llm-base-url", default=None, help="OpenAI-compatible endpoint (e.g. vllm http://host:8000/v1)")
    parser.add_argument("--llm-model", default=None)
    parser.add_argument("--llm-api-key", default=None)
    args = parser.parse_args()

    kb_root = Path(args.kb_root)
    kb_ready = _ensure_kb(kb_root, Path(args.fragments_path), Path(args.docs_path))

    # ---- Case 1: agent with NO knowledge base ------------------------- #
    agent_no_kb = ToolCallingAgent(store=None, backend="mock")
    case1 = agent_no_kb.run(args.question)
    _print_result("Case 1 — agent WITHOUT knowledge base (no tools)", case1)

    # ---- Case 2: agent WITH knowledge base ---------------------------- #
    store = KnowledgeStore(kb_root) if kb_ready else None
    agent_with_kb = ToolCallingAgent(
        store=store,
        backend=args.backend,
        base_url=args.llm_base_url,
        model=args.llm_model,
        api_key=args.llm_api_key,
    )
    case2 = agent_with_kb.run(args.question)
    _print_result("Case 2 — agent WITH knowledge base (tool-calling)", case2)

    # ---- Summary ------------------------------------------------------ #
    print(f"\n{'=' * 70}\nSummary\n{'=' * 70}")
    print(json.dumps(
        {
            "case1_no_kb": {
                "tools_available": case1.tools_available,
                "tool_call_count": len(case1.tool_calls),
                "grounded": case1.grounded,
                "citation_count": len(case1.citations),
            },
            "case2_with_kb": {
                "tools_available": case2.tools_available,
                "tool_call_count": len(case2.tool_calls),
                "grounded": case2.grounded,
                "citation_count": len(case2.citations),
                "kb_stats": store.stats() if store else None,
            },
            "delta": {
                "tool_calls": len(case2.tool_calls) - len(case1.tool_calls),
                "citations": len(case2.citations) - len(case1.citations),
            },
        },
        ensure_ascii=False,
        indent=2,
    ))


if __name__ == "__main__":
    main()
