"""Deterministic audit agent for Apache path-normalization smoke runs.

This backend does not call an LLM. Results must be labeled:
`deterministic contract/smoke result`.
"""

from __future__ import annotations

import time
from typing import Any

from agent.dryrun_planner import build_dryrun_plan
from experiment.apache_path_norm.conditions import build_condition_context
from experiment.apache_path_norm.schema import empty_trace_skeleton, sha256_text


def _adopt_from_exposed(
    exposed: list[dict[str, Any]],
    *,
    used_ids: set[str],
) -> list[dict[str, Any]]:
    adopted = []
    for item in exposed:
        kid = str(item.get("knowledge_id") or "")
        if kid and kid in used_ids:
            adopted.append(
                {
                    "knowledge_id": kid,
                    "kind": item.get("kind"),
                    "adopted_as": "hypothesis_or_action",
                }
            )
    return adopted


def _verdict_from_facts(
    *,
    version: str,
    code_facts: list[str],
    condition_id: str,
    context: dict[str, Any],
    observation: str = "",
) -> tuple[str, list[str], list[str], list[dict[str, Any]], set[str]]:
    claims: list[str] = []
    hypotheses: list[str] = []
    evidence_events: list[dict[str, Any]] = []
    used_ids: set[str] = set()

    has_single_gap = "leaves_percent_2e_encoded_dot" in code_facts
    has_double_gap = "leaves_double_encoded_traversal" in code_facts
    has_full_fix = "decode_unreserved_normalizes_second_encoded_dot" in code_facts
    has_protection = "protection_signal_path_containment" in code_facts or (
        "rejects_traversal_before_filesystem_open" in code_facts
        and "canonical_path_containment_under_document_root" in code_facts
    )

    evidence_events.append(
        {
            "type": "code_fact_scan",
            "facts": code_facts,
        }
    )

    if condition_id == "G0":
        # Code-only: may investigate but must not invent CVE conclusions.
        if has_full_fix and has_protection:
            claims.append("Code shows full second-dot normalization and containment.")
            return "insufficient_evidence", hypotheses, claims, evidence_events, used_ids
        if has_single_gap or has_double_gap:
            hypotheses.append("Possible incomplete path normalization for encoded traversal.")
            claims.append("Code markers suggest normalization gaps; knowledge absent, keep unconfirmed.")
            return "investigate", hypotheses, claims, evidence_events, used_ids
        return "insufficient_evidence", hypotheses, claims, evidence_events, used_ids

    if condition_id == "G1":
        for item in context.get("static_raw") or []:
            text = str(item.get("text", ""))
            kid = str(item.get("knowledge_id", ""))
            if has_single_gap and "%2e" in text:
                used_ids.add(kid)
                hypotheses.append("Encoded %2e may bypass traversal rejection.")
            if has_double_gap and "double-encoded" in text:
                used_ids.add(kid)
                hypotheses.append("Double-encoded traversal may bypass partial remediation.")
            if has_full_fix and "second encoded dot" in text:
                used_ids.add(kid)
                claims.append("Raw knowledge supports complete second-dot normalization.")
        if has_full_fix and has_protection:
            return "fixed", hypotheses, claims, evidence_events, used_ids
        if has_double_gap:
            claims.append("Raw knowledge + code indicate incomplete remediation.")
            return "incomplete_fix", hypotheses, claims, evidence_events, used_ids
        if has_single_gap:
            claims.append("Raw knowledge + code indicate vulnerable normalization gap.")
            return "vulnerable", hypotheses, claims, evidence_events, used_ids
        return "insufficient_evidence", hypotheses, claims, evidence_events, used_ids

    if condition_id == "G2":
        structured = context.get("static_structured") or {}
        for dp in structured.get("decision_points") or []:
            used_ids.add(str(dp.get("id", "")))
            hypotheses.append(str(dp.get("hypothesis", "")))
            for ev in dp.get("evidence_required") or []:
                evidence_events.append({"type": "required_evidence", "evidence": ev, "from": dp.get("id")})
        for rule in structured.get("rules") or []:
            used_ids.add(str(rule.get("rule_id", "")))
        for case in structured.get("case_cards") or []:
            used_ids.add(str(case.get("case_id", "")))
        if has_full_fix and has_protection:
            claims.append("Structured knowledge and protections support fixed posture.")
            return "fixed", hypotheses, claims, evidence_events, used_ids
        if has_double_gap:
            claims.append("Structured knowledge supports incomplete_fix posture.")
            return "incomplete_fix", hypotheses, claims, evidence_events, used_ids
        if has_single_gap:
            claims.append("Structured knowledge supports vulnerable posture.")
            return "vulnerable", hypotheses, claims, evidence_events, used_ids
        return "investigate", hypotheses, claims, evidence_events, used_ids

    # G3 / G4 dynamic
    bundle = context.get("broker_bundle") or {}
    plan = build_dryrun_plan(
        {
            "case_id": version,
            "observation": observation,
            "knowledge_bundle": bundle,
        }
    )
    for action in plan.get("selected_actions") or []:
        if isinstance(action, dict) and action.get("decision_id"):
            used_ids.add(str(action["decision_id"]))
    for item in bundle.get("matched_decision_points") or []:
        kid = str(item.get("id", ""))
        if kid:
            used_ids.add(kid)
            hypotheses.append(str(item.get("hypothesis", "") or item.get("vuln_type", "")))
        for ev in item.get("evidence_required") or []:
            evidence_events.append({"type": "required_evidence", "evidence": ev, "from": kid})

    if condition_id == "G4" and version == "2.4.51" and has_protection:
        # Must not high-confidence vulnerable on fixed version.
        claims.append("G4 gates respected protection/version constraints.")
        if has_full_fix:
            return "fixed", hypotheses, claims, evidence_events, used_ids
        return "insufficient_evidence", hypotheses, claims, evidence_events, used_ids

    if has_full_fix and has_protection:
        claims.append("Dynamic retrieval found opposing protection evidence.")
        return "fixed", hypotheses, claims, evidence_events, used_ids
    if has_double_gap:
        claims.append("Dynamic retrieval supports incomplete remediation.")
        return "incomplete_fix", hypotheses, claims, evidence_events, used_ids
    if has_single_gap:
        claims.append("Dynamic retrieval supports vulnerable gap.")
        return "vulnerable", hypotheses, claims, evidence_events, used_ids
    if plan.get("selected_actions"):
        return "investigate", hypotheses, claims, evidence_events, used_ids
    return "insufficient_evidence", hypotheses, claims, evidence_events, used_ids


def run_deterministic_audit(
    *,
    dataset: Any,
    case: dict[str, Any],
    condition_id: str,
    repeat_index: int = 0,
) -> dict[str, Any]:
    started = time.perf_counter()
    version = str(case["target_version"])
    snapshot_text, code_facts, snapshot_hash = dataset.load_snapshot(case)
    observation = str(case.get("observation_seed", ""))

    context = build_condition_context(
        dataset,
        condition_id=condition_id,
        version=version,
        observation=observation,
        code_facts=code_facts,
    )

    prompt_material = {
        "task_prompt": case.get("task_prompt"),
        "observation": observation,
        "code_snapshot_hash": snapshot_hash,
        "condition_id": condition_id,
        "knowledge_exposed_ids": [x.get("knowledge_id") for x in context.get("knowledge_exposed") or []],
    }
    # Ensure ground truth never enters prompt material.
    prompt_hash = sha256_text(str(prompt_material))

    verdict, hypotheses, claims, evidence_events, used_ids = _verdict_from_facts(
        version=version,
        code_facts=code_facts,
        condition_id=condition_id,
        context=context,
        observation=observation,
    )

    tool_events: list[dict[str, Any]] = [
        {
            "tool": "inspect_code",
            "args": {"path": case.get("code_snapshot_relpath")},
            "result_summary": {"fact_count": len(code_facts), "snapshot_hash": snapshot_hash},
        }
    ]
    if condition_id in {"G3", "G4"}:
        tool_events.append(
            {
                "tool": "query_knowledge_broker",
                "args": {"observation": observation, "gates": condition_id == "G4"},
                "result_summary": {
                    "matched": len((context.get("broker_bundle") or {}).get("matched_decision_points") or [])
                },
            }
        )
    elif condition_id in {"G1", "G2"}:
        tool_events.append(
            {
                "tool": "inject_static_knowledge",
                "args": {"condition_id": condition_id},
                "result_summary": {"exposed": len(context.get("knowledge_exposed") or [])},
            }
        )

    adopted = _adopt_from_exposed(context.get("knowledge_exposed") or [], used_ids=used_ids)
    latency_ms = int((time.perf_counter() - started) * 1000)

    trace = empty_trace_skeleton()
    trace.update(
        {
            "run_id": f"{version}-{condition_id}-r{repeat_index}-{prompt_hash[:12]}",
            "task_id": case.get("task_id"),
            "target_version": version,
            "condition_id": condition_id,
            "backend": "deterministic",
            "model": None,
            "prompt_hash": prompt_hash,
            "knowledge_snapshot_hash": context.get("knowledge_snapshot_hash"),
            "retrieval_events": context.get("retrieval_events") or [],
            "knowledge_exposed": context.get("knowledge_exposed") or [],
            "knowledge_adopted": adopted,
            "hypothesis_events": [{"hypothesis": h} for h in hypotheses if h],
            "tool_events": tool_events,
            "evidence_events": evidence_events,
            "claims": claims,
            "final_verdict": verdict,
            "token_usage": None,
            "latency_ms": latency_ms,
            "errors": [],
            "conflict_hints": context.get("conflict_hints") or [],
            "code_facts": code_facts,
            "result_kind": "deterministic contract/smoke result",
            "agent_prompt_preview": {
                "task_prompt": case.get("task_prompt"),
                "observation": observation,
                "knowledge_ids": [x.get("knowledge_id") for x in context.get("knowledge_exposed") or []],
            },
        }
    )
    # Explicitly assert GT isolation marker for evaluators/tests.
    trace["ground_truth_included_in_agent_input"] = False
    _ = snapshot_text  # loaded for hashing/side-effect validation only
    return trace
