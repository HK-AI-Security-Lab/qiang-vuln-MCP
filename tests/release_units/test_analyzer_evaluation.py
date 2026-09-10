from __future__ import annotations

import json
from pathlib import Path

from dig_mcp_gateway.evaluation import evaluate_fixture_suite
from dig_mcp_gateway.evaluation_cli import main


FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "analyzer_evaluation"


def test_phase5_fixture_baseline_is_exact_and_deterministic() -> None:
    report = evaluate_fixture_suite(FIXTURES)

    assert report.passed
    assert report.metrics == {
        "case_count": 4,
        "provider_success_rate": 1.0,
        "precision": 1.0,
        "recall": 1.0,
        "f1": 1.0,
        "location_accuracy": 1.0,
        "deterministic": True,
        "true_positive": 5,
        "false_positive": 0,
        "false_negative": 0,
    }


def test_fixture_evaluation_cli_emits_machine_readable_report(capsys) -> None:
    exit_code = main((str(FIXTURES), "--require-pass"))
    value = json.loads(capsys.readouterr().out)

    assert exit_code == 0
    assert value["passed"] is True
    assert value["suite"] == "phase5-offline-analyzer-baseline"
