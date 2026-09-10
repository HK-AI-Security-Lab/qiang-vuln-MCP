from __future__ import annotations

import json
from pathlib import Path

from eval.evaluate_cve_gold import evaluate_cve_gold
from pipeline.run_offline_pipeline import run_offline_pipeline


def _copy_gold_sources_to_docs(gold_root: Path, docs_root: Path) -> Path:
    docs_root.mkdir(parents=True, exist_ok=True)
    for source_path in gold_root.glob("*/source.md"):
        target = docs_root / source_path.parent.name / "source.md"
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(source_path.read_text(encoding="utf-8"), encoding="utf-8")
    return docs_root


def _read_jsonl(path: Path) -> list[dict]:
    if not path.exists():
        return []
    return [json.loads(line) for line in path.read_text(encoding="utf-8").splitlines() if line.strip()]


def test_pipeline_writes_decision_points_for_cve_gold_sources(tmp_path: Path) -> None:
    project_root = Path(__file__).resolve().parents[2]
    gold_root = project_root / "tests" / "fixtures" / "legacy" / "eval" / "cve_gold_sources"
    docs_root = _copy_gold_sources_to_docs(gold_root, tmp_path / "docs")
    output_root = tmp_path / "output"

    result = run_offline_pipeline(mode="a2", docs_path=docs_root, output_root=output_root)

    decision_points_path = Path(result["outputs"]["decision_points"])
    rows = _read_jsonl(decision_points_path)
    assert rows
    assert all(row["source_refs"] for row in rows)
    assert all(row["recommended_actions"] for row in rows)

    report = evaluate_cve_gold(gold_root=gold_root, output_root=output_root / "kb")
    assert report["summary"]["total_predicted_decision_points"] > 0
    assert report["metrics"]["decision_hit_rate"] > 0
    assert report["metrics"]["action_executable_rate"] > 0
