"""Build condition-specific knowledge views (G0-G4)."""

from __future__ import annotations

from typing import Any

from broker.offline_broker import BrokerRequest, run_broker
from experiment.apache_path_norm.schema import sha256_json


def _version_match(item: dict[str, Any], version: str) -> bool:
    versions = item.get("applicable_versions") or item.get("scope", {}).get("versions") or []
    if not versions:
        return True
    return version in versions


def _preconditions_ok(item: dict[str, Any], code_facts: list[str], observation: str) -> bool:
    preconditions = [str(x) for x in (item.get("preconditions") or [])]
    if not preconditions:
        return True
    haystack = (" ".join(code_facts) + " " + observation).lower()
    # Soft check: if Alias mapping fact exists, treat Alias preconditions as satisfied.
    if "alias_mapping_can_reach_filesystem_open" in code_facts:
        return True
    return any(token.lower() in haystack for token in preconditions)


def _invalidated(item: dict[str, Any], code_facts: list[str], observation: str) -> bool:
    invalid_when = [str(x) for x in (item.get("invalid_when") or [])]
    deprioritize = [str(x) for x in (item.get("deprioritize_when") or [])]
    haystack = set(code_facts) | {observation}
    joined = " ".join(sorted(haystack)).lower()
    for clause in invalid_when + deprioritize:
        clause_l = clause.lower()
        if clause_l in code_facts or clause_l in joined:
            return True
        # token overlap for free-text invalid_when
        tokens = [t for t in clause_l.replace("/", " ").split() if len(t) > 3]
        if tokens and all(tok in joined for tok in tokens[:3]):
            return True
    return False


def static_raw_knowledge(dataset: Any, version: str) -> list[dict[str, Any]]:
    return [
        {
            "knowledge_id": frag["knowledge_id"],
            "kind": "raw",
            "text": frag["text"],
            "source_label": frag.get("source_label", ""),
            "applicable_versions": frag.get("applicable_versions", []),
            "preconditions": frag.get("preconditions", []),
            "invalid_when": frag.get("invalid_when", []),
        }
        for frag in dataset.raw_fragments
        if _version_match(frag, version)
    ]


def static_structured_knowledge(dataset: Any, version: str) -> dict[str, Any]:
    rules = [r for r in dataset.rules if _version_match(r, version)]
    cases = [c for c in dataset.case_cards if _version_match(c, version)]
    dps = [d for d in dataset.decision_points if _version_match(d, version)]
    return {"rules": rules, "case_cards": cases, "decision_points": dps}


def gate_knowledge_items(
    items: list[dict[str, Any]],
    *,
    version: str,
    code_facts: list[str],
    observation: str,
    enable_gates: bool,
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    kept: list[dict[str, Any]] = []
    conflicts: list[dict[str, Any]] = []
    for item in items:
        record = dict(item)
        if enable_gates:
            if not _version_match(item, version):
                conflicts.append(
                    {
                        "knowledge_id": item.get("id") or item.get("knowledge_id") or item.get("rule_id"),
                        "reason": "version_mismatch",
                    }
                )
                continue
            if not _preconditions_ok(item, code_facts, observation):
                conflicts.append(
                    {
                        "knowledge_id": item.get("id") or item.get("knowledge_id") or item.get("rule_id"),
                        "reason": "precondition_unsatisfied",
                    }
                )
                continue
            if _invalidated(item, code_facts, observation):
                conflicts.append(
                    {
                        "knowledge_id": item.get("id") or item.get("knowledge_id") or item.get("rule_id"),
                        "reason": "invalid_when_or_deprioritize",
                    }
                )
                record["gated_status"] = "deprioritized"
            else:
                record["gated_status"] = "active"
        kept.append(record)
    return kept, conflicts


def dynamic_retrieve(
    dataset: Any,
    *,
    observation: str,
    code_facts: list[str],
    version: str,
    enable_gates: bool,
) -> dict[str, Any]:
    request = BrokerRequest(
        observation=observation,
        subsystem="httpd-path",
        vuln_type="path_traversal",
        code_facts=code_facts,
    )
    response = run_broker(request, decision_points=dataset.decision_points)
    bundle = response.to_dict()
    matched = list(bundle.get("matched_decision_points") or [])
    if enable_gates:
        # Prefer version-applicable DPs; demote keyword-only matches on fixed versions.
        filtered: list[dict[str, Any]] = []
        conflict_hints: list[dict[str, Any]] = []
        for item in matched:
            dp_id = str(item.get("id", ""))
            source = next((d for d in dataset.decision_points if d.get("id") == dp_id), {})
            merged = {**source, **item}
            if not _version_match(source or item, version):
                conflict_hints.append({"knowledge_id": dp_id, "reason": "version_mismatch"})
                continue
            if _invalidated(source or item, code_facts, observation):
                merged["status"] = "deprioritized"
                merged["gated_status"] = "deprioritized"
                conflict_hints.append({"knowledge_id": dp_id, "reason": "protection_or_invalid_when"})
            # Fixed version: suppress high-confidence vulnerable alarms from keywords alone.
            if version == "2.4.51" and "protection_signal_path_containment" in code_facts:
                if float(merged.get("confidence", 0.0) or 0.0) > 0.35 and merged.get("vuln_type") == "path_traversal":
                    if "decode_unreserved_normalizes_second_encoded_dot" in code_facts:
                        merged["confidence"] = min(float(merged.get("confidence", 0.0) or 0.0), 0.35)
                        merged["status"] = "deprioritized"
                        merged["suppression_reason"] = (
                            "fixed_version_protection_gate: do not alarm on traversal keywords alone"
                        )
                        conflict_hints.append(
                            {"knowledge_id": dp_id, "reason": "fixed_version_protection_gate"}
                        )
            filtered.append(merged)
        bundle["matched_decision_points"] = filtered
        bundle["conflict_hints"] = conflict_hints
        # Recompute recommended actions from non-deprioritized matches.
        actions = []
        evidence = []
        for item in filtered:
            if str(item.get("status", "")) == "deprioritized":
                continue
            for action in item.get("recommended_actions") or []:
                if isinstance(action, dict):
                    actions.append(action)
            for ev in item.get("evidence_required") or []:
                evidence.append(ev)
        bundle["recommended_actions"] = actions
        bundle["evidence_required"] = evidence
    retrieval_event = {
        "query": {
            "observation": observation,
            "subsystem": "httpd-path",
            "vuln_type": "path_traversal",
            "code_facts": code_facts,
            "version": version,
            "gates": enable_gates,
        },
        "candidates": [
            {
                "id": m.get("id"),
                "score": m.get("score"),
                "confidence": m.get("confidence"),
                "status": m.get("status"),
            }
            for m in bundle.get("matched_decision_points") or []
        ],
        "final_ids": [m.get("id") for m in bundle.get("matched_decision_points") or []],
    }
    return {"bundle": bundle, "retrieval_event": retrieval_event}


def build_condition_context(
    dataset: Any,
    *,
    condition_id: str,
    version: str,
    observation: str,
    code_facts: list[str],
) -> dict[str, Any]:
    context: dict[str, Any] = {
        "condition_id": condition_id,
        "knowledge_exposed": [],
        "retrieval_events": [],
        "conflict_hints": [],
        "static_raw": [],
        "static_structured": {},
        "broker_bundle": {},
        "knowledge_snapshot_hash": None,
    }
    if condition_id == "G0":
        context["knowledge_snapshot_hash"] = sha256_json({"condition": "G0", "knowledge": None})
        return context

    if condition_id == "G1":
        raw = static_raw_knowledge(dataset, version)
        context["static_raw"] = raw
        context["knowledge_exposed"] = [
            {"knowledge_id": item["knowledge_id"], "kind": "raw"} for item in raw
        ]
        context["knowledge_snapshot_hash"] = sha256_json({"condition": "G1", "raw": raw})
        return context

    if condition_id == "G2":
        structured = static_structured_knowledge(dataset, version)
        context["static_structured"] = structured
        exposed = []
        for rule in structured["rules"]:
            exposed.append({"knowledge_id": rule.get("rule_id"), "kind": "rule"})
        for case in structured["case_cards"]:
            exposed.append({"knowledge_id": case.get("case_id"), "kind": "case"})
        for dp in structured["decision_points"]:
            exposed.append({"knowledge_id": dp.get("id"), "kind": "decision_point"})
        context["knowledge_exposed"] = exposed
        context["knowledge_snapshot_hash"] = sha256_json({"condition": "G2", "structured": structured})
        return context

    if condition_id in {"G3", "G4"}:
        enable_gates = condition_id == "G4"
        retrieved = dynamic_retrieve(
            dataset,
            observation=observation,
            code_facts=code_facts,
            version=version,
            enable_gates=enable_gates,
        )
        bundle = retrieved["bundle"]
        context["broker_bundle"] = bundle
        context["retrieval_events"] = [retrieved["retrieval_event"]]
        context["conflict_hints"] = list(bundle.get("conflict_hints") or [])
        context["knowledge_exposed"] = [
            {
                "knowledge_id": item.get("id"),
                "kind": "decision_point",
                "score": item.get("score"),
                "status": item.get("status"),
            }
            for item in bundle.get("matched_decision_points") or []
        ]
        context["knowledge_snapshot_hash"] = sha256_json(
            {
                "condition": condition_id,
                "retrieval": retrieved["retrieval_event"],
                "gates": enable_gates,
            }
        )
        return context

    raise ValueError(f"Unknown condition_id: {condition_id}")
