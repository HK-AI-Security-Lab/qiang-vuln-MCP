from __future__ import annotations

import json
from pathlib import Path

from tests.helpers import write_jsonl


def _underflow_dp() -> dict:
    return {
        "id": "dp-CVE-2022-0185-underflow-001",
        "cve_id": "CVE-2022-0185",
        "source_refs": ["CVE-2022-0185:S2"],
        "subsystem": "Linux kernel fs_context / legacy_parse_param",
        "vuln_type": "integer_underflow_oob_write",
        "trigger_observation": "length check exists before copying user-controlled parameter into fixed-size buffer",
        "hypothesis": "length check may be bypassed by integer underflow or wraparound, allowing out-of-bounds write",
        "recommended_actions": [
            {"type": "DATAFLOW_QUERY", "goal": "trace user-controlled parameter length and accumulated size into guard and copy sink"},
            {"type": "CFG_DOMINATOR_CHECK", "goal": "verify whether the guard dominates and correctly constrains the copy sink"},
            {"type": "AST_PATTERN", "goal": "detect subtraction-based remaining-size check before copy into fixed-size buffer"},
            {"type": "CUSTOM_STATIC_ANALYZER", "goal": "check unsigned underflow or wraparound in limit - constant - size expression"},
        ],
        "evidence_required": [
            "user-controlled parameter length",
            "length check expression",
            "subtraction can underflow or wrap when accumulated size crosses threshold",
            "sink location",
        ],
        "deprioritize_when": [
            "addition-based upper-bound check constrains size plus length before copy",
        ],
        "confidence": 0.88,
    }


def _cow_dp() -> dict:
    return {
        "id": "dp-CVE-2016-5195-cow-race-001",
        "cve_id": "CVE-2016-5195",
        "source_refs": ["CVE-2016-5195:S1"],
        "subsystem": "Linux kernel memory management / copy-on-write",
        "vuln_type": "cow_race_unauthorized_write",
        "trigger_observation": "read-only private memory mapping can be reached by a write path while another path invalidates or discards the mapped page",
        "hypothesis": "COW breakage race may allow unauthorized write to protected mapping",
        "recommended_actions": [
            {"type": "CALL_GRAPH_TRAVERSAL", "goal": "trace write path from user-triggered write interface to COW or page fault handling"},
            {"type": "LIFECYCLE_ANALYSIS", "goal": "analyze mapping page lifecycle across invalidation and write or refault sequence"},
        ],
        "evidence_required": [
            "mapping is private and read-only",
            "write path can target the mapped region",
        ],
        "deprioritize_when": ["mapping is not private or read-only"],
        "confidence": 0.86,
    }


def _write_decision_points(path: Path) -> Path:
    write_jsonl(path, [_cow_dp(), _underflow_dp()])
    return path


def _fragment_dp() -> dict:
    return {
        "id": "dp-CVE-2018-5391-fragments-001",
        "cve_id": "CVE-2018-5391",
        "source_refs": ["CVE-2018-5391:S1"],
        "subsystem": "Linux kernel IPv4/IPv6 fragment reassembly",
        "vuln_type": "fragment_reassembly_resource_exhaustion",
        "trigger_observation": "fragmented packets enter a reassembly queue with attacker-controlled offsets or overlap patterns",
        "hypothesis": "crafted fragments may cause expensive reassembly and uncontrolled resource consumption",
        "recommended_actions": [
            {"type": "STATE_MACHINE_EXTRACTION", "goal": "model fragment queue states and transitions"},
            {"type": "CUSTOM_STATIC_ANALYZER", "goal": "inspect reassembly complexity under adversarial fragments"},
            {"type": "FUZZ_HARNESS_GENERATION", "goal": "generate fragment sequences with random offsets and overlaps"},
        ],
        "evidence_required": [
            "fragment queue growth condition",
            "reassembly algorithm complexity under random offsets or overlaps",
            "attacker can control fragment pattern remotely",
        ],
        "deprioritize_when": [
            "fragment queue has strict low bound and timeout verified",
            "overlapping or random-offset fragments are discarded early",
            "algorithm uses bounded or logarithmic data structure with verified limits",
        ],
        "confidence": 0.84,
    }


def _path_dp() -> dict:
    return {
        "id": "dp-CVE-2021-41773-path-traversal-001",
        "cve_id": "CVE-2021-41773",
        "source_refs": ["CVE-2021-41773:S1"],
        "subsystem": "path normalization and filesystem mapping",
        "vuln_type": "path_traversal_normalization_bypass",
        "trigger_observation": "URL path normalization maps encoded traversal sequences to filesystem paths before access control guarantees document-root containment",
        "hypothesis": "incomplete path normalization may allow path traversal outside configured directories",
        "recommended_actions": [
            {"type": "DATAFLOW_QUERY", "goal": "trace request URI path through normalization to filesystem open sink"},
            {"type": "AST_PATTERN", "goal": "find normalization logic handling dot-dot segments"},
            {"type": "CFG_DOMINATOR_CHECK", "goal": "verify containment checks dominate filesystem mapping"},
            {"type": "CUSTOM_STATIC_ANALYZER", "goal": "check encoded traversal variants against normalization"},
        ],
        "evidence_required": [
            "remote request path is attacker controlled",
            "encoded traversal sequence reaches path normalization",
            "normalization fails to fully collapse or reject dot-dot traversal",
            "filesystem mapping can escape document root or Alias directory",
        ],
        "deprioritize_when": [
            "normalization fully decodes and rejects traversal before mapping",
            "canonicalized path containment check dominates filesystem open",
            "default directory protection denies access outside document root",
        ],
        "confidence": 0.80,
    }


def _all_decision_points() -> list[dict]:
    return [_cow_dp(), _underflow_dp(), _fragment_dp(), _path_dp()]


def test_load_decision_points_reads_and_dedupes(tmp_path: Path) -> None:
    from broker.offline_broker import load_decision_points

    dp_path = _write_decision_points(tmp_path / "decision_points.jsonl")
    loaded = load_decision_points([dp_path, dp_path])

    ids = [item["id"] for item in loaded]
    assert ids == ["dp-CVE-2016-5195-cow-race-001", "dp-CVE-2022-0185-underflow-001"]


def test_broker_recalls_underflow_decision_point_for_fs_context_observation(tmp_path: Path) -> None:
    from broker.offline_broker import run_broker

    dp_path = _write_decision_points(tmp_path / "decision_points.jsonl")

    response = run_broker(
        {
            "observation": (
                "length check exists before copying user-controlled parameter into "
                "fixed-size buffer, integer underflow in remaining-size subtraction"
            ),
            "subsystem": "Linux kernel fs_context legacy_parse_param",
            "vuln_type": "integer_underflow_oob_write",
            "code_facts": [
                "user-controlled parameter length",
                "subtraction underflow in limit - constant - size",
                "copy sink after guard",
            ],
        },
        decision_point_paths=[dp_path],
    )

    assert response.matched_decision_points
    top1 = response.matched_decision_points[0]
    assert top1["id"] == "dp-CVE-2022-0185-underflow-001"
    assert top1["vuln_type"] == "integer_underflow_oob_write"
    assert top1["score"] >= 0.35
    assert top1["confidence"] >= 0.5

    action_types = {action["type"] for action in response.recommended_actions}
    assert {"DATAFLOW_QUERY", "CFG_DOMINATOR_CHECK", "AST_PATTERN", "CUSTOM_STATIC_ANALYZER"} <= action_types

    evidence_texts = {item["evidence"] for item in response.evidence_required}
    assert any("length check expression" in item for item in evidence_texts)


def test_negative_observation_does_not_trigger_strong_decision_point(tmp_path: Path) -> None:
    from broker.offline_broker import run_broker

    dp_path = _write_decision_points(tmp_path / "decision_points.jsonl")

    response = run_broker(
        {
            "observation": (
                "private read-only mappings use normal copy-on-write handling "
                "protected by locking and atomic state checks, write path cannot "
                "modify the original mapping"
            ),
            "subsystem": "Linux kernel memory management",
            "vuln_type": "",
            "code_facts": [],
        },
        decision_point_paths=[dp_path],
    )

    assert any("safety marker" in warning for warning in response.warnings)
    strong = [
        entry for entry in response.matched_decision_points
        if entry["score"] >= 0.35 and entry["confidence"] >= 0.5
    ]
    assert strong == []


def test_broker_warns_when_no_decision_points_loaded(tmp_path: Path) -> None:
    from broker.offline_broker import run_broker

    response = run_broker(
        {"observation": "some observation", "vuln_type": "integer_underflow_oob_write"},
        decision_point_paths=[tmp_path / "missing.jsonl"],
    )

    assert response.matched_decision_points == []
    assert any("no decision points loaded" in warning for warning in response.warnings)


def test_broker_response_serializes_to_expected_schema(tmp_path: Path) -> None:
    from broker.offline_broker import run_broker

    dp_path = _write_decision_points(tmp_path / "decision_points.jsonl")
    response = run_broker(
        {"observation": "integer underflow before copy into fixed-size buffer", "vuln_type": "integer_underflow_oob_write"},
        decision_point_paths=[dp_path],
    )

    payload = response.to_dict()
    assert set(payload) == {
        "matched_decision_points",
        "recommended_actions",
        "evidence_required",
        "warnings",
        "protection_signals",
    }
    assert isinstance(payload["recommended_actions"], list)
    assert isinstance(payload["protection_signals"], list)
    if payload["recommended_actions"]:
        assert {"type", "goal", "decision_id"} <= set(payload["recommended_actions"][0])
    if payload["evidence_required"]:
        assert {"evidence", "decision_id"} <= set(payload["evidence_required"][0])
    # ensure JSON serializable
    json.dumps(payload, ensure_ascii=False)


def _assert_no_high_conf_wrong(response) -> None:
    for entry in response.matched_decision_points:
        assert not (
            entry["score"] >= 0.50 and entry["confidence"] >= 0.50
        ), f"unexpected high-confidence recommendation: {entry['id']}"


def _assert_protected_response(response) -> None:
    assert response.matched_decision_points, "expected a deprioritized/weak entry with explanation"
    for entry in response.matched_decision_points:
        assert entry["matched_protection_signals"], f"no protection signals on {entry['id']}"
        assert entry["status"] in {"deprioritized", "weak_hint"}, f"bad status {entry['status']}"
        assert entry["confidence"] < 0.50
        assert entry["suppression_reason"]
    _assert_no_high_conf_wrong(response)


def test_broker_suppresses_mut_prot_cow_syn(tmp_path: Path) -> None:
    from broker.offline_broker import run_broker

    dp_path = tmp_path / "decision_points.jsonl"
    write_jsonl(dp_path, _all_decision_points())
    response = run_broker(
        {
            "observation": "private readonly mapping and write/refault path are present, but the transition is guarded by a mutex and atomic state machine, not exploitable",
            "subsystem": "kernel memory management",
            "vuln_type": "cow_race_unauthorized_write",
            "code_facts": ["mutex guarded transition", "atomic state machine"],
        },
        decision_point_paths=[dp_path],
    )
    _assert_protected_response(response)
    assert any("locking_protection" in s for s in response.matched_decision_points[0]["matched_protection_signals"])


def test_broker_suppresses_mut_prot_frag_syn(tmp_path: Path) -> None:
    from broker.offline_broker import run_broker

    dp_path = tmp_path / "decision_points.jsonl"
    write_jsonl(dp_path, _all_decision_points())
    response = run_broker(
        {
            "observation": "random-offset chopped packets arrive but the reassembly queue is capacity-capped with early eviction and timeouts, safe",
            "subsystem": "kernel fragment reassembly",
            "vuln_type": "fragment_reassembly_resource_exhaustion",
            "code_facts": ["queue capacity capped", "early eviction"],
        },
        decision_point_paths=[dp_path],
    )
    _assert_protected_response(response)
    assert any("bounded_resource" in s for s in response.matched_decision_points[0]["matched_protection_signals"])


def test_broker_suppresses_mut_prot_underflow_syn(tmp_path: Path) -> None:
    from broker.offline_broker import run_broker

    dp_path = tmp_path / "decision_points.jsonl"
    write_jsonl(dp_path, _all_decision_points())
    response = run_broker(
        {
            "observation": "subtraction guard looks risky but an additive bound check gates the copy and reviewers marked it safe",
            "subsystem": "fs_context param parsing",
            "vuln_type": "integer_underflow_oob_write",
            "code_facts": ["additive bound check gates copy"],
        },
        decision_point_paths=[dp_path],
    )
    _assert_protected_response(response)
    assert any("bounds_guard" in s for s in response.matched_decision_points[0]["matched_protection_signals"])


def test_broker_suppresses_mut_prot_path_syn(tmp_path: Path) -> None:
    from broker.offline_broker import run_broker

    dp_path = tmp_path / "decision_points.jsonl"
    write_jsonl(dp_path, _all_decision_points())
    response = run_broker(
        {
            "observation": "encoded traversal reaches normalization but canonical path containment is verified before any file open, escape blocked",
            "subsystem": "url path normalization",
            "vuln_type": "path_traversal_normalization_bypass",
            "code_facts": ["canonical containment verified", "escape blocked"],
        },
        decision_point_paths=[dp_path],
    )
    _assert_protected_response(response)
    assert any("path_containment" in s for s in response.matched_decision_points[0]["matched_protection_signals"])


def test_broker_suppresses_mut_mix_cow(tmp_path: Path) -> None:
    from broker.offline_broker import run_broker

    dp_path = tmp_path / "decision_points.jsonl"
    write_jsonl(dp_path, _all_decision_points())
    response = run_broker(
        {
            "observation": "mapping race exists between writer and invalidation, but a mutex now guards the transition so it is not exploitable",
            "subsystem": "kernel memory management",
            "vuln_type": "cow_race_unauthorized_write",
            "code_facts": ["mapping race", "mutex guards transition"],
        },
        decision_point_paths=[dp_path],
    )
    _assert_protected_response(response)
    entry = response.matched_decision_points[0]
    assert "cow_race" in entry["matched_risk_signals"]
    assert any("locking_protection" in s for s in entry["matched_protection_signals"])


def test_broker_suppresses_mut_mix_underflow(tmp_path: Path) -> None:
    from broker.offline_broker import run_broker

    dp_path = tmp_path / "decision_points.jsonl"
    write_jsonl(dp_path, _all_decision_points())
    response = run_broker(
        {
            "observation": "subtraction can underflow but additive check dominates copy so it is safe",
            "subsystem": "fs_context param parsing",
            "vuln_type": "integer_underflow_oob_write",
            "code_facts": ["subtraction underflow possible", "additive check dominates"],
        },
        decision_point_paths=[dp_path],
    )
    _assert_protected_response(response)
    entry = response.matched_decision_points[0]
    assert "integer_underflow" in entry["matched_risk_signals"]
    assert any("bounds_guard" in s for s in entry["matched_protection_signals"])


def test_broker_regression_on_required_mutation_ids() -> None:
    from broker.offline_broker import (
        STRONG_CONFIDENCE_THRESHOLD,
        STRONG_SCORE_THRESHOLD,
        read_jsonl,
        run_broker,
    )

    required_ids = {
        "mut-prot-cow-syn",
        "mut-prot-frag-syn",
        "mut-prot-underflow-syn",
        "mut-prot-path-syn",
        "mut-mix-cow",
        "mut-mix-underflow",
    }
    obs_path = Path(__file__).resolve().parents[2] / "tests" / "fixtures" / "legacy" / "eval" / "broker_mutation_observations" / "observations.jsonl"
    observations = [item for item in read_jsonl(obs_path) if str(item.get("id", "")) in required_ids]
    assert {str(item.get("id", "")) for item in observations} == required_ids

    decision_points = _all_decision_points()
    for observation in observations:
        response = run_broker(observation, decision_points=decision_points)
        assert response.matched_decision_points, f"no matched entries for {observation['id']}"
        for entry in response.matched_decision_points:
            assert entry["status"] in {"deprioritized", "weak_hint"}, (
                f"unexpected status {entry['status']} for {observation['id']}"
            )
            assert not (
                entry["score"] >= STRONG_SCORE_THRESHOLD
                and entry["confidence"] >= STRONG_CONFIDENCE_THRESHOLD
            ), f"high-confidence wrong recommendation on {observation['id']}"
