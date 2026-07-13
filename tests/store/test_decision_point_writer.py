from __future__ import annotations

import json
from pathlib import Path

from pipeline.contracts import DecisionPoint


def test_write_decision_points_store_writes_jsonl(tmp_path: Path) -> None:
    from store.write_decision_points import write_decision_points_store

    output_path = tmp_path / "kb" / "decision_points.jsonl"
    result = write_decision_points_store(
        [
            DecisionPoint(
                id="dp-001",
                cve_id="CVE-TEST-1",
                source_refs=["CVE-TEST-1:S1"],
                subsystem="Linux kernel",
                vuln_type="integer_underflow",
                trigger_observation="length check before copy",
                hypothesis="integer underflow may bypass guard",
                recommended_actions=[{"type": "AST_PATTERN", "goal": "find subtraction guard"}],
                evidence_required=["length check expression", "copy sink"],
                deprioritize_when=["addition based bound check exists"],
                confidence=0.8,
            )
        ],
        output_path=output_path,
    )

    assert result == output_path
    rows = [json.loads(line) for line in output_path.read_text(encoding="utf-8").splitlines()]
    assert rows[0]["id"] == "dp-001"
    assert rows[0]["source_refs"] == ["CVE-TEST-1:S1"]
    assert rows[0]["recommended_actions"][0]["type"] == "AST_PATTERN"
