from __future__ import annotations

from pathlib import Path

import pytest

from experiment.framework import Condition
from experiment.openharmony_useriam.runner import run_smoke
from experiment.phase5b_ablation import PHASE5B_ARMS, build_phase5b_report


def _metrics(accuracy: float, complete: float, fp: float, tools: int):
    return {
        "verdict_accuracy": accuracy,
        "evidence_completion_rate": complete,
        "correct_with_complete_evidence_rate": complete,
        "fixed_negative_false_positive_rate": fp,
        "tool_calls": tools,
        "token_usage": 50,
        "latency_ms": 0,
        "per_case": [],
    }


def test_phase5b_report_maps_four_arms_and_measures_synergy() -> None:
    summary = {
        "run_count": 40,
        "traces_hash": "traces",
        "source_snapshot_hash": "source",
        "code_snapshot_hash": "code",
        "knowledge_snapshot_hash": "knowledge",
        "report": {
            "registered_evaluable_case_count": 10,
            "conditions": {
                "C0": _metrics(0.3, 0.2, 0.0, 30),
                "C1": _metrics(0.3, 0.2, 0.0, 50),
                "C2": _metrics(0.7, 0.3, 1.0, 60),
                "C4": _metrics(1.0, 0.8, 0.0, 60),
            },
        },
    }

    report = build_phase5b_report(summary)

    assert tuple(report["arms"]) == tuple(PHASE5B_ARMS)
    assert report["run_count"] == 40
    assert report["comparisons"]["both_vs_base"]["verdict_accuracy_delta_pp"] == 70.0
    assert (
        report["comparisons"]["both_vs_best_single"][
            "correct_with_complete_evidence_delta_pp"
        ]
        == 50.0
    )
    assert report["passed"] is True


def test_useriam_smoke_rejects_redefined_or_duplicate_conditions(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="registered capability definitions"):
        run_smoke(
            dataset_root=tmp_path / "missing",
            output_root=tmp_path / "out",
            conditions=(Condition("C0", ("read_source_file", "extra")),),
        )
    with pytest.raises(ValueError, match="unique"):
        run_smoke(
            dataset_root=tmp_path / "missing",
            output_root=tmp_path / "out",
            conditions=(Condition.by_id("C0"), Condition.by_id("C0")),
        )
