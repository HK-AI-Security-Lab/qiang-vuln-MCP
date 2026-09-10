from __future__ import annotations

import argparse
import json
from dataclasses import asdict, is_dataclass
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Literal

from expert_doc.block_classifier import classify_chunks
from expert_doc.case_card_builder import build_case_cards
from expert_doc.decision_point_extractor import extract_decision_points
from expert_doc.rule_extractor import extract_structured_rules
from expert_doc.semantic_slicer import build_semantic_chunks
from expert_doc.vector_embedder import embed_chunks
from fragment.clue_extractor import extract_clue_cards
from fragment.pattern_clusterer import cluster_and_generalize
from fragment.pattern_library_builder import build_danger_pattern_entries
from source.load_expert_docs import load_expert_docs
from source.load_fragments import load_historical_fragments
from store.case_writer import write_case_store
from store.rag_writer import write_rag_store
from store.rule_writer import write_rule_store
from store.write_decision_points import write_decision_points_store

PipelineMode = Literal["a1", "a2", "both"]
_VALID_MODES: tuple[str, ...] = ("a1", "a2", "both")


def _cfg_value(config: Any, *names: str, default: Any = None) -> Any:
    for name in names:
        if hasattr(config, name):
            value = getattr(config, name)
            if value is not None:
                return value
    return default


def _to_path(value: Any) -> Path:
    if isinstance(value, Path):
        return value
    return Path(str(value))


def _to_dict(item: Any) -> dict[str, Any]:
    if isinstance(item, dict):
        return dict(item)
    if is_dataclass(item):
        return asdict(item)
    if hasattr(item, "__dict__"):
        return dict(item.__dict__)
    return {"value": str(item)}


def _write_jsonl(path: Path, rows: list[Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8") as fp:
        for row in rows:
            fp.write(json.dumps(_to_dict(row), ensure_ascii=False) + "\n")


def _resolve_mode(explicit: str | None, config: Any) -> str:
    raw = explicit or _cfg_value(config, "mode", default="both") or "both"
    mode = str(raw).strip().lower()
    if mode not in _VALID_MODES:
        raise ValueError(f"Unsupported pipeline mode: {raw!r}. Expected one of {_VALID_MODES}.")
    return mode


def _run_a1_line(fragments_path: Path, frag_dir: Path) -> dict[str, Any]:
    try:
        fragments = load_historical_fragments(fragments_path)
    except Exception as exc:
        raise RuntimeError(f"A1 source fragments input failed: {exc}") from exc

    clue_cards = extract_clue_cards(fragments, error_output_path=frag_dir / "clue_errors.jsonl")
    generic_patterns = cluster_and_generalize(clue_cards)
    danger_patterns = build_danger_pattern_entries(generic_patterns)

    _write_jsonl(frag_dir / "clue_cards.jsonl", clue_cards)

    return {
        "fragments": fragments,
        "clue_cards": clue_cards,
        "danger_patterns": danger_patterns,
    }


def _run_a2_line(
    docs_path: Path,
    doc_dir: Path,
    *,
    embedding_provider: str,
    embedding_model: Any,
    vector_dim: int,
) -> dict[str, Any]:
    try:
        docs = load_expert_docs(docs_path)
    except Exception as exc:
        raise RuntimeError(f"A2 source expert docs input failed: {exc}") from exc

    chunks = build_semantic_chunks(docs)
    classified = classify_chunks(chunks)
    constraint_chunks = classified.get("constraint", [])
    case_chunks = classified.get("case", [])
    embed_source = classified.get("principle", []) + classified.get("process", [])

    rules = extract_structured_rules(constraint_chunks)
    cases = build_case_cards(case_chunks)
    decision_points = extract_decision_points(chunks)
    vectors = embed_chunks(
        embed_source,
        vector_dim=vector_dim,
        embedding_provider=embedding_provider,
        embedding_model=embedding_model,
    )

    _write_jsonl(doc_dir / "semantic_chunks.jsonl", chunks)
    flat_classified = [item for items in classified.values() for item in items]
    _write_jsonl(doc_dir / "classified_chunks.jsonl", flat_classified)

    return {
        "docs": docs,
        "chunks": chunks,
        "classified": classified,
        "rules": rules,
        "cases": cases,
        "decision_points": decision_points,
        "vectors": vectors,
    }


def run_offline_pipeline(
    config: Any | None = None,
    *,
    mode: str | None = None,
    fragments_path: str | Path | None = None,
    docs_path: str | Path | None = None,
    output_root: str | Path | None = None,
    output_dir: str | Path | None = None,
) -> dict[str, Any]:
    cfg = config or SimpleNamespace()
    resolved_mode = _resolve_mode(mode, cfg)

    run_a1 = resolved_mode in ("a1", "both")
    run_a2 = resolved_mode in ("a2", "both")

    resolved_fragments_path = fragments_path or _cfg_value(cfg, "fragments_path")
    resolved_docs_path = docs_path or _cfg_value(cfg, "docs_path")

    if run_a1 and not resolved_fragments_path:
        raise RuntimeError("A1 source fragments input missing: fragments_path is required")
    if run_a2 and not resolved_docs_path:
        raise RuntimeError("A2 source expert docs input missing: docs_path is required")

    root = output_root or output_dir or _cfg_value(cfg, "output_root", "output_dir", default=".artifacts/legacy")
    output_root_path = _to_path(root)
    frag_dir = _to_path(_cfg_value(cfg, "frag_output_dir", default=output_root_path / "frag"))
    doc_dir = _to_path(_cfg_value(cfg, "doc_output_dir", default=output_root_path / "doc"))
    kb_dir = _to_path(_cfg_value(cfg, "kb_output_dir", default=output_root_path / "kb"))
    frag_dir.mkdir(parents=True, exist_ok=True)
    doc_dir.mkdir(parents=True, exist_ok=True)
    kb_dir.mkdir(parents=True, exist_ok=True)

    embedding_provider = str(_cfg_value(cfg, "embedding_provider", default="hash"))
    embedding_model = _cfg_value(cfg, "embedding_model", default=None)
    vector_dim = int(_cfg_value(cfg, "vector_dim", default=8))

    fragments: list[Any] = []
    clue_cards: list[Any] = []
    danger_patterns: list[Any] = []
    docs: list[Any] = []
    rules: list[Any] = []
    cases: list[Any] = []
    decision_points: list[Any] = []
    vectors: list[Any] = []

    stages_run: list[str] = []

    if run_a1:
        a1 = _run_a1_line(_to_path(resolved_fragments_path), frag_dir)
        fragments = a1["fragments"]
        clue_cards = a1["clue_cards"]
        danger_patterns = a1["danger_patterns"]
        stages_run.append("a1")

    if run_a2:
        a2 = _run_a2_line(
            _to_path(resolved_docs_path),
            doc_dir,
            embedding_provider=embedding_provider,
            embedding_model=embedding_model,
            vector_dim=vector_dim,
        )
        docs = a2["docs"]
        rules = a2["rules"]
        cases = a2["cases"]
        decision_points = a2["decision_points"]
        vectors = a2["vectors"]
        stages_run.append("a2")

    # Keep output schema stable even when one side is skipped.
    if not run_a1:
        _write_jsonl(frag_dir / "clue_cards.jsonl", clue_cards)
    if not run_a2:
        _write_jsonl(doc_dir / "semantic_chunks.jsonl", [])
        _write_jsonl(doc_dir / "classified_chunks.jsonl", [])

    rag_path = write_rag_store(vectors, danger_patterns, output_path=kb_dir / "rag_vectors.jsonl")
    rule_path = write_rule_store(rules, danger_patterns, output_path=kb_dir / "rules.yaml")
    case_path = write_case_store(cases, danger_patterns, output_path=kb_dir / "case_cards.jsonl")
    decision_points_path = write_decision_points_store(
        decision_points,
        output_path=kb_dir / "decision_points.jsonl",
    )

    return {
        "mode": resolved_mode,
        "stages_run": stages_run,
        "fragments": len(fragments),
        "docs": len(docs),
        "clue_cards": len(clue_cards),
        "patterns": len(danger_patterns),
        "rules": len(rules),
        "cases": len(cases),
        "vectors": len(vectors),
        "decision_points": len(decision_points),
        "outputs": {
            "clue_cards": str(frag_dir / "clue_cards.jsonl"),
            "semantic_chunks": str(doc_dir / "semantic_chunks.jsonl"),
            "classified_chunks": str(doc_dir / "classified_chunks.jsonl"),
            "rag_vectors": str(rag_path),
            "rules": str(rule_path),
            "case_cards": str(case_path),
            "decision_points": str(decision_points_path),
        },
    }


def _build_cli() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(description="Run the stopped legacy card/RAG pipeline explicitly.")
    parser.add_argument(
        "--enable-legacy-cards",
        action="store_true",
        help="Required acknowledgement for historical card/RAG experiments.",
    )
    parser.add_argument("--mode", choices=["a1", "a2", "both"], default="both", help="Which entry to run.")
    parser.add_argument("--fragments-path", default=None, help="Path to input historical fragments (required for a1/both).")
    parser.add_argument("--docs-path", default=None, help="Path to expert docs (required for a2/both).")
    parser.add_argument("--output-root", default=".artifacts/legacy", help="Output root directory.")
    parser.add_argument("--embedding-provider", default="hash", help="hash|fastembed|auto")
    parser.add_argument("--embedding-model", default=None, help="Embedding model name")
    parser.add_argument("--vector-dim", type=int, default=8, help="Vector dimension for hash provider")
    return parser


def main() -> None:
    parser = _build_cli()
    args = parser.parse_args()
    if not args.enable_legacy_cards:
        parser.error(
            "the legacy card/RAG pipeline is stopped; pass --enable-legacy-cards only for a historical experiment"
        )
    result = run_offline_pipeline(
        config=SimpleNamespace(
            fragments_path=args.fragments_path,
            docs_path=args.docs_path,
            output_root=args.output_root,
            embedding_provider=args.embedding_provider,
            embedding_model=args.embedding_model,
            vector_dim=args.vector_dim,
        ),
        mode=args.mode,
    )
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
