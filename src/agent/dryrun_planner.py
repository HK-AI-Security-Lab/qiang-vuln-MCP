"""Deterministic Agent dry-run planner.

Goal:
    Convert broker `knowledge_bundle` into an executable, evidence-oriented
    audit plan without calling real tools or LLMs.

Contract:
    input:
        {
          "case_id": "",
          "observation": "",
          "knowledge_bundle": {}
        }

    output:
        {
          "case_id": "",
          "audit_plan": [],
          "selected_actions": [],
          "required_evidence": [],
          "claims": [],
          "cautions": []
        }
"""

from __future__ import annotations

from typing import Any

from broker.offline_broker import RISK_CONCEPTS


STRONG_SCORE_THRESHOLD = 0.35
STRONG_CONFIDENCE_THRESHOLD = 0.50


def _dedupe_actions(actions: Any) -> list[dict[str, str]]:
    if not isinstance(actions, list):
        return []
    deduped: list[dict[str, str]] = []
    seen: set[tuple[str, str, str]] = set()
    for item in actions:
        if not isinstance(item, dict):
            continue
        action_type = str(item.get("type", "") or "")
        goal = str(item.get("goal", "") or "")
        decision_id = str(item.get("decision_id", "") or "")
        key = (action_type, goal, decision_id)
        if not action_type or key in seen:
            continue
        seen.add(key)
        deduped.append(
            {
                "type": action_type,
                "goal": goal,
                "decision_id": decision_id,
            }
        )
    return deduped


def _dedupe_evidence(evidence_items: Any) -> list[str]:
    if not isinstance(evidence_items, list):
        return []
    deduped: list[str] = []
    seen: set[str] = set()
    for item in evidence_items:
        if isinstance(item, dict):
            text = str(item.get("evidence", "") or "")
        else:
            text = str(item or "")
        text = text.strip()
        if not text or text in seen:
            continue
        seen.add(text)
        deduped.append(text)
    return deduped


def _is_ambiguous_observation(observation: str) -> bool:
    lower = observation.lower()
    markers = (
        "unclear",
        "unknown",
        "no clear",
        "intermittent",
        "sporadic",
        "cannot reproduce",
        "no stable stack",
        "needs more evidence",
    )
    return any(marker in lower for marker in markers)


def _has_risk_hint(observation: str) -> bool:
    lower = observation.lower()
    for phrases in RISK_CONCEPTS.values():
        if any(phrase in lower for phrase in phrases):
            return True
    return False


def _infer_behavior(
    observation: str,
    knowledge_bundle: dict[str, Any],
    selected_actions: list[dict[str, str]],
) -> str:
    matched = knowledge_bundle.get("matched_decision_points", []) or []
    protection_signals = knowledge_bundle.get("protection_signals", []) or []
    has_protection = bool(protection_signals) or any(
        bool(item.get("matched_protection_signals"))
        for item in matched
        if isinstance(item, dict)
    )
    has_strong_recommended = any(
        isinstance(item, dict)
        and str(item.get("status", "")) == "recommended"
        and float(item.get("score", 0.0) or 0.0) >= STRONG_SCORE_THRESHOLD
        and float(item.get("confidence", 0.0) or 0.0) >= STRONG_CONFIDENCE_THRESHOLD
        for item in matched
    )
    if has_protection:
        return "deprioritize"
    if has_strong_recommended and selected_actions:
        return "investigate"
    if matched:
        return "weak_hint"
    if _is_ambiguous_observation(observation) or _has_risk_hint(observation):
        return "weak_hint"
    return "no_strong_claim"


def _derive_vuln_hint(knowledge_bundle: dict[str, Any]) -> str:
    matched = knowledge_bundle.get("matched_decision_points", []) or []
    for item in matched:
        if isinstance(item, dict):
            vuln_type = str(item.get("vuln_type", "") or "")
            if vuln_type:
                return vuln_type
    return "potential vulnerability path"


def _build_audit_plan_steps(
    behavior: str,
    selected_actions: list[dict[str, str]],
    required_evidence: list[str],
) -> list[str]:
    steps: list[str] = []
    if behavior == "investigate":
        steps.append("Prioritize targeted audit based on broker knowledge_bundle.")
    elif behavior == "deprioritize":
        steps.append("Keep this hypothesis deprioritized because protection conditions are present.")
    elif behavior == "weak_hint":
        steps.append("Treat this as a weak hint and collect additional evidence first.")
    else:
        steps.append("No strong claim: maintain watch-only posture until new evidence appears.")

    action_prefix = "Execute" if behavior == "investigate" else "Optional low-priority check"
    for action in selected_actions:
        steps.append(f"{action_prefix} {action['type']}: {action['goal']}.")

    if required_evidence:
        evidence_text = "; ".join(required_evidence[:6])
        steps.append(f"Collect evidence before conclusion: {evidence_text}.")
    else:
        steps.append("Collect additional evidence before conclusion.")

    steps.append("Do not conclude vulnerability before required evidence is complete.")
    return steps


def _build_claims(behavior: str, vuln_hint: str) -> list[str]:
    if behavior == "investigate":
        return [f"Hypothesis: {vuln_hint} may exist and requires evidence-backed verification."]
    if behavior == "deprioritize":
        return ["Protection signals dominate the current path; keep this item downgraded unless contradictory evidence appears."]
    if behavior == "weak_hint":
        return ["Current signals are inconclusive; treat as weak hint and request more evidence."]
    return ["No vulnerability conclusion is made from the current observation."]


def _build_cautions(behavior: str, knowledge_bundle: dict[str, Any]) -> list[str]:
    cautions = [
        f"behavior: {behavior}",
        "Do not convert hypothesis into a vulnerability conclusion without required evidence.",
    ]
    protection_signals = knowledge_bundle.get("protection_signals", []) or []
    if protection_signals:
        cautions.append("Protection signals detected: " + ", ".join(str(item) for item in protection_signals))
    warnings = knowledge_bundle.get("warnings", []) or []
    if warnings:
        cautions.append("Broker warnings: " + " | ".join(str(item) for item in warnings[:3]))
    return cautions


def build_dryrun_plan(payload: dict[str, Any]) -> dict[str, Any]:
    """Build a deterministic audit plan from a broker knowledge bundle."""
    case_id = str(payload.get("case_id", "") or "")
    observation = str(payload.get("observation", "") or "")
    knowledge_bundle = payload.get("knowledge_bundle", {})
    if not isinstance(knowledge_bundle, dict):
        knowledge_bundle = {}

    selected_actions = _dedupe_actions(knowledge_bundle.get("recommended_actions", []))
    required_evidence = _dedupe_evidence(knowledge_bundle.get("evidence_required", []))

    behavior = _infer_behavior(
        observation=observation,
        knowledge_bundle=knowledge_bundle,
        selected_actions=selected_actions,
    )
    vuln_hint = _derive_vuln_hint(knowledge_bundle)

    return {
        "case_id": case_id,
        "audit_plan": _build_audit_plan_steps(
            behavior=behavior,
            selected_actions=selected_actions,
            required_evidence=required_evidence,
        ),
        "selected_actions": selected_actions,
        "required_evidence": required_evidence,
        "claims": _build_claims(behavior=behavior, vuln_hint=vuln_hint),
        "cautions": _build_cautions(behavior=behavior, knowledge_bundle=knowledge_bundle),
    }


__all__ = ["build_dryrun_plan"]
