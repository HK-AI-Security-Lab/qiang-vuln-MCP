"""Offline broker stub.

Maps an observation to a ranked list of DecisionPoints and aggregates the
recommended tool actions and evidence requirements. This is a keyword /
token-overlap matcher only — no vector store, no LLM judge, no Agent loop.

Input:
    {
      "observation": "",
      "subsystem": "",
      "vuln_type": "",
      "code_facts": []
    }

Output:
    {
      "matched_decision_points": [],
      "recommended_actions": [],
      "evidence_required": [],
      "warnings": [],
      "protection_signals": []
    }

Scoring / suppression:
    base_score = 0.40*obs_overlap + 0.20*code_overlap
                 + vuln_weight*vuln_match + 0.10*subsystem_match
    vuln_weight = 0.30 normally, 0.10 when protection signals are present
    (so a bare vuln_type match can no longer force a strong recommendation
    through protective wording).

    Protection signals (concept families, not hardcoded sample ids) trigger:
      - confidence capped at PROTECTION_CONFIDENCE_CAP (0.35)
      - score *= 0.3 (or *= 0.2 when signals overlap decision.deprioritize_when)
      - status = "deprioritized" / "weak_hint" with suppression_reason
    Mixed risk + protection signals never yield a high-confidence recommendation.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Iterable


MATCH_THRESHOLD = 0.25
STRONG_SCORE_THRESHOLD = 0.35
STRONG_CONFIDENCE_THRESHOLD = 0.50
PROTECTION_CONFIDENCE_CAP = 0.35
WEAK_HINT_SCORE_THRESHOLD = 0.35

DEFAULT_DECISION_POINT_PATHS = (
    ".artifacts/legacy/eval_cve_gold/decision_points.jsonl",
    ".artifacts/legacy/eval_cve_holdout/decision_points.jsonl",
)

STOPWORDS = {
    "a", "an", "and", "are", "as", "be", "by", "can", "for", "from", "if",
    "in", "into", "is", "it", "may", "of", "or", "the", "to", "when", "with",
    "that", "this", "these", "those", "their", "its", "has", "have", "had",
    "was", "were", "will", "would", "should", "must", "not", "no", "yes",
    "after", "before", "while", "another", "other", "such", "than", "then",
}

# Legacy fixed safety markers (kept as a fallback protection signal).
SAFETY_MARKERS = (
    "protected by locking",
    "protected by atomic",
    "atomic state checks",
    "atomic state check",
    "bounded queues",
    "bounded queue",
    "strict low bound",
    "overlap rejection",
    "overlaps are discarded",
    "overlapping fragments are discarded",
    "fully decodes",
    "rejects traversal",
    "rejects dot-dot",
    "before filesystem open",
    "normal copy-on-write",
    "normal cow",
    "verified locking",
    "verified limits",
    "containment check dominates",
    "default directory protection",
    "describes expected safe behavior",
    "not a vulnerability",
    "safe behavior",
)

# Protection concept families: phrase triggers (matched as lowercase substrings
# in the observation) + concept tokens (used to test overlap with a decision's
# deprioritize_when clause). Phrases are chosen to be unambiguous protective
# wording that does not appear in pure risk descriptions.
PROTECTION_CONCEPTS: dict[str, dict[str, Any]] = {
    "locking_protection": {
        "phrases": (
            "mutex", "spinlock", "guarded by", "guarded with", "atomic state",
            "atomic check", "atomic transition", "hardened with",
            "synchronized", "serialized", "exclusive access",
            "protected by locking", "protected by atomic", "verified locking",
            "atomic state checks",
        ),
        "tokens": {
            "lock", "locking", "locked", "mutex", "spinlock", "atomic",
            "guard", "guarded", "serialize", "serialized", "synchronized",
            "exclusive", "hardened", "verified",
        },
    },
    "bounded_resource": {
        "phrases": (
            "bounded queue", "bounded queues", "bounded ring", "bounded buffer",
            "bounded insertion", "capacity-capped", "capacity capped", "capped",
            "strict cap", "strict low bound", "early eviction", "eviction",
            "quota", "rate limit", "rate-limit", "queue limit",
            "memory threshold", "timeout", "timeouts", "early drop", "low bound",
        ),
        "tokens": {
            "bounded", "bound", "cap", "capped", "quota", "limit", "threshold",
            "eviction", "evict", "timeout", "rate", "drop", "discard", "low",
        },
    },
    "path_containment": {
        "phrases": (
            "canonical path containment", "containment is verified",
            "containment verified", "containment check dominates",
            "containment check passes", "containment enforced",
            "enforces containment", "canonicalized path",
            "under document root", "under the document root",
            "reject traversal", "rejects traversal", "rejects dot-dot",
            "reject dot-dot", "escape blocked", "denies access outside",
            "denies escape", "default directory protection",
            "before filesystem open", "fully decodes", "fully decoded",
        ),
        "tokens": {
            "canonical", "canonicalized", "containment", "root", "reject",
            "rejects", "decode", "decodes", "traversal", "dot", "escape",
            "blocked", "denies", "denied", "protection", "open",
        },
    },
    "bounds_guard": {
        "phrases": (
            "additive bound", "additive check", "addition-based",
            "upper-bound check", "upper bound check", "upper-bound validation",
            "size + length", "size plus length", "guard gates copy",
            "gates the copy", "gates copy", "checked before copy",
            "worst-case sizing", "worst-case size", "worst-case buffer",
            "worst-case", "sizing validation", "size calculation accounts",
            "additive check dominates", "bound check gates",
            "bound check dominates", "checked against remaining",
            "validated before",
        ),
        "tokens": {
            "additive", "addition", "bound", "upper", "guard", "gates",
            "gated", "worst", "case", "sizing", "size", "length", "check",
            "checked", "accounts", "validated", "validation",
        },
    },
    "decoder_capacity": {
        "phrases": (
            "first-pass sizing", "first-pass size", "first pass size",
            "capacity check", "capacity checks", "preflight size",
            "pre-flight size", "required size", "reject if exceeds capacity",
            "rejects if exceeds", "capacity before", "size calculation before",
            "bounds every write", "capacity verified", "verified limits",
            "verified limit",
        ),
        "tokens": {
            "first", "pass", "capacity", "preflight", "required", "exceeds",
            "reject", "rejects", "bounds", "verified", "limit", "size",
            "calculation",
        },
    },
    "fragment_rejection": {
        "phrases": (
            "reject overlap", "rejects overlap", "discard overlap",
            "discards overlap", "overlapping fragments are discarded",
            "overlaps are discarded", "overlap fragments are discarded",
            "overlap rejection", "bounded insertion", "early drop",
            "early rejection", "discarded early", "discard early",
        ),
        "tokens": {
            "reject", "rejects", "discard", "discards", "overlap",
            "overlapping", "bounded", "early", "drop", "queue", "insertion",
        },
    },
    "safe_behavior": {
        "phrases": (
            "not exploitable", "not a vulnerability", "not vulnerable",
            "confirmed safe", "marked it safe", "marked safe",
            "marked as safe", "safe behavior", "no exhaustion possible",
            "prevent overflow", "prevents write past", "prevents overflow",
            "blocks any overrun", "block any overrun", "blocks out-of-bounds",
            "cannot corrupt", "cannot modify",
        ),
        "tokens": {
            "safe", "safely", "exploitable", "vulnerability", "prevent",
            "prevents", "blocks", "block", "cannot", "corrupt", "modify",
            "confirmed", "marked",
        },
    },
}

# Risk concept families aligned with the supported vuln types. Used only to
# populate matched_risk_signals for explanation; they do not affect scoring.
RISK_CONCEPTS: dict[str, tuple[str, ...]] = {
    "cow_race": (
        "cow", "copy-on-write", "copy on write", "madvise", "race",
        "invalidation", "invalidates", "refault", "read-only mapping",
        "private mapping", "write path", "mapped page",
    ),
    "fragment_reassembly": (
        "fragment", "fragments", "fragmented", "reassembly", "reassembly queue",
        "random offset", "random offsets", "overlap", "resource exhaustion",
        "chopped packets",
    ),
    "integer_underflow": (
        "underflow", "wraparound", "subtraction", "length check", "size check",
        "remaining-size", "fixed-size buffer", "out-of-bounds write",
        "integer overflow",
    ),
    "argument_unescape": (
        "unescape", "backslash", "argv", "argument", "shell-mode",
        "heap buffer", "escape",
    ),
    "decoder_table": (
        "huffman", "buildhuffmantable", "libwebp", "webp",
        "table construction", "decoder table", "image bitstream",
        "heap buffer", "allocation",
    ),
    "path_traversal": (
        "path traversal", "traversal", "encoded", "dot-dot", "%2e",
        "path normalization", "normalization", "document root",
        "filesystem open", "alias",
    ),
}


@dataclass
class BrokerRequest:
    observation: str = ""
    subsystem: str = ""
    vuln_type: str = ""
    code_facts: list[str] = field(default_factory=list)

    @classmethod
    def from_dict(cls, data: dict[str, Any]) -> "BrokerRequest":
        code_facts = data.get("code_facts", []) or []
        if not isinstance(code_facts, list):
            code_facts = [str(code_facts)]
        return cls(
            observation=str(data.get("observation", "") or ""),
            subsystem=str(data.get("subsystem", "") or ""),
            vuln_type=str(data.get("vuln_type", "") or ""),
            code_facts=[str(item) for item in code_facts],
        )


@dataclass
class BrokerResponse:
    matched_decision_points: list[dict[str, Any]] = field(default_factory=list)
    recommended_actions: list[dict[str, Any]] = field(default_factory=list)
    evidence_required: list[dict[str, Any]] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    protection_signals: list[str] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "matched_decision_points": self.matched_decision_points,
            "recommended_actions": self.recommended_actions,
            "evidence_required": self.evidence_required,
            "warnings": self.warnings,
            "protection_signals": self.protection_signals,
        }


def read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        return []
    rows: list[dict[str, Any]] = []
    for line in path.read_text(encoding="utf-8").splitlines():
        if not line.strip():
            continue
        item = json.loads(line)
        if isinstance(item, dict):
            rows.append(item)
    return rows


def load_decision_points(paths: Iterable[str | Path]) -> list[dict[str, Any]]:
    """Load and dedupe DecisionPoint records from one or more jsonl files."""
    seen: set[str] = set()
    points: list[dict[str, Any]] = []
    for raw_path in paths:
        for row in read_jsonl(Path(raw_path)):
            dp_id = str(row.get("id", ""))
            if not dp_id or dp_id in seen:
                continue
            seen.add(dp_id)
            points.append(row)
    return points


def _tokens(value: Any) -> set[str]:
    text = json.dumps(value, ensure_ascii=False) if isinstance(value, (dict, list)) else str(value)
    return {
        token
        for token in re.findall(r"[A-Za-z0-9_]+", text.lower())
        if token not in STOPWORDS and len(token) > 1
    }


def _recall(needle: set[str], haystack: set[str]) -> float:
    if not needle:
        return 0.0
    return len(needle & haystack) / len(needle)


def _has_legacy_safety_marker(observation: str) -> str | None:
    lower = observation.lower()
    for marker in SAFETY_MARKERS:
        if marker in lower:
            return marker
    return None


def _detect_protection_signals(observation: str) -> list[str]:
    lower = observation.lower()
    signals: list[str] = []
    for concept_name, spec in PROTECTION_CONCEPTS.items():
        for phrase in spec["phrases"]:
            if phrase in lower:
                signals.append(concept_name)
                break
    if _has_legacy_safety_marker(observation):
        if "legacy_safety_marker" not in signals:
            signals.append("legacy_safety_marker")
    return signals


def _detect_risk_signals(observation: str) -> list[str]:
    lower = observation.lower()
    signals: list[str] = []
    for concept_name, phrases in RISK_CONCEPTS.items():
        for phrase in phrases:
            if phrase in lower:
                signals.append(concept_name)
                break
    return signals


def _protection_deprioritize_overlap(
    protection_signals: list[str], decision: dict[str, Any]
) -> set[str]:
    """Return the protection concept names whose tokens overlap deprioritize_when."""
    deprio_tokens = _tokens(decision.get("deprioritize_when", []))
    if not deprio_tokens:
        return set()
    overlapping: set[str] = set()
    for signal in protection_signals:
        spec = PROTECTION_CONCEPTS.get(signal)
        if not spec:
            continue
        if spec["tokens"] & deprio_tokens:
            overlapping.add(signal)
    return overlapping


def _score_components(request: BrokerRequest, decision: dict[str, Any]) -> dict[str, float]:
    obs_text = f"{request.observation} {request.subsystem}".strip()
    obs_tokens = _tokens(obs_text)

    dp_text = " ".join(
        str(decision.get(field, ""))
        for field in ("trigger_observation", "hypothesis", "subsystem")
    )
    dp_tokens = _tokens(dp_text)
    obs_overlap = _recall(obs_tokens, dp_tokens)

    code_tokens = _tokens(request.code_facts) if request.code_facts else set()
    dp_evidence_tokens = _tokens(
        [decision.get("evidence_required", []), decision.get("trigger_observation", "")]
    )
    code_overlap = _recall(code_tokens, dp_evidence_tokens) if code_tokens else 0.0

    vuln_match = 0.0
    request_vuln = str(request.vuln_type or "").strip()
    dp_vuln = str(decision.get("vuln_type", "") or "").strip()
    if request_vuln and dp_vuln:
        if request_vuln == dp_vuln:
            vuln_match = 1.0
        else:
            vuln_match = _recall(_tokens(request_vuln), _tokens(dp_vuln))

    subsystem_match = 0.0
    if request.subsystem:
        subsystem_match = _recall(_tokens(request.subsystem), _tokens(decision.get("subsystem", "")))

    return {
        "obs_overlap": round(obs_overlap, 4),
        "code_overlap": round(code_overlap, 4),
        "vuln_match": round(vuln_match, 4),
        "subsystem_match": round(subsystem_match, 4),
    }


def _build_matched_entry(
    decision: dict[str, Any],
    base_score: float,
    effective_score: float,
    effective_confidence: float,
    status: str,
    risk_signals: list[str],
    protection_signals: list[str],
    suppression_reason: str,
    components: dict[str, float],
) -> dict[str, Any]:
    return {
        "id": decision.get("id", ""),
        "decision_id": decision.get("id", ""),
        "cve_id": decision.get("cve_id", ""),
        "vuln_type": decision.get("vuln_type", ""),
        "subsystem": decision.get("subsystem", ""),
        "source_refs": decision.get("source_refs", []),
        "confidence": round(effective_confidence, 4),
        "source_confidence": float(decision.get("confidence", 0.0) or 0.0),
        "score": round(effective_score, 4),
        "base_score": round(base_score, 4),
        "status": status,
        "matched_risk_signals": risk_signals,
        "matched_protection_signals": protection_signals,
        "suppression_reason": suppression_reason,
        "score_components": components,
    }


def _is_strong(entry: dict[str, Any]) -> bool:
    return (
        float(entry.get("score", 0.0)) >= STRONG_SCORE_THRESHOLD
        and float(entry.get("confidence", 0.0)) >= STRONG_CONFIDENCE_THRESHOLD
    )


def run_broker(
    request: BrokerRequest | dict[str, Any],
    decision_points: list[dict[str, Any]] | None = None,
    decision_point_paths: Iterable[str | Path] | None = None,
) -> BrokerResponse:
    if isinstance(request, dict):
        request = BrokerRequest.from_dict(request)

    if decision_points is None:
        paths = list(decision_point_paths or DEFAULT_DECISION_POINT_PATHS)
        decision_points = load_decision_points(paths)

    warnings: list[str] = []
    protection_signals = _detect_protection_signals(request.observation)
    risk_signals = _detect_risk_signals(request.observation)
    if protection_signals:
        warnings.append(
            "protection signals detected ("
            + ", ".join(protection_signals)
            + "); safety marker suppression applied"
        )
    if risk_signals and protection_signals:
        warnings.append(
            "mixed risk and protection signals; high-confidence recommendation disabled"
        )

    vuln_weight = 0.10 if protection_signals else 0.30
    # When protection signals are present, use a lower inclusion threshold so
    # that observations which would otherwise match still surface as
    # deprioritized entries with an explanation (instead of vanishing). The
    # confidence cap below ensures they can never become strong/high-confidence.
    inclusion_threshold = 0.15 if protection_signals else MATCH_THRESHOLD

    scored: list[tuple[float, float, float, str, str, dict[str, Any], dict[str, float]]] = []
    for decision in decision_points:
        components = _score_components(request, decision)
        base_score = (
            0.40 * components["obs_overlap"]
            + 0.20 * components["code_overlap"]
            + vuln_weight * components["vuln_match"]
            + 0.10 * components["subsystem_match"]
        )
        if base_score < inclusion_threshold:
            continue

        source_confidence = float(decision.get("confidence", 0.0) or 0.0)
        effective_score = base_score
        effective_confidence = source_confidence
        status = "recommended"
        suppression_reason = ""

        if protection_signals:
            deprio_overlap = _protection_deprioritize_overlap(protection_signals, decision)
            if deprio_overlap:
                effective_score = base_score * 0.2
                suppression_reason = (
                    "protection signals overlap deprioritize_when: "
                    + ", ".join(sorted(deprio_overlap))
                )
                status = "deprioritized"
            else:
                effective_score = base_score * 0.3
                suppression_reason = (
                    "protection signals present: " + ", ".join(protection_signals)
                )
                status = "deprioritized"
            effective_confidence = min(source_confidence, PROTECTION_CONFIDENCE_CAP)
            if risk_signals and status != "deprioritized":
                status = "weak_hint"
        else:
            if effective_score < WEAK_HINT_SCORE_THRESHOLD or source_confidence < STRONG_CONFIDENCE_THRESHOLD:
                status = "weak_hint"

        # Mixed risk + protection can never be high-confidence even if score is high.
        if risk_signals and protection_signals:
            effective_confidence = min(effective_confidence, PROTECTION_CONFIDENCE_CAP)
            if status == "recommended":
                status = "weak_hint"
                suppression_reason = "mixed risk and protection signals"

        scored.append(
            (
                effective_score,
                base_score,
                effective_confidence,
                status,
                suppression_reason,
                decision,
                components,
            )
        )

    if not decision_points:
        warnings.append("no decision points loaded from configured paths")
    if not request.observation.strip():
        warnings.append("empty observation; nothing to match")

    scored.sort(key=lambda item: item[0], reverse=True)

    matched_entries: list[dict[str, Any]] = []
    recommended_actions: list[dict[str, Any]] = []
    evidence_required: list[dict[str, Any]] = []

    for effective_score, base_score, effective_confidence, status, suppression_reason, decision, components in scored:
        entry = _build_matched_entry(
            decision=decision,
            base_score=base_score,
            effective_score=effective_score,
            effective_confidence=effective_confidence,
            status=status,
            risk_signals=risk_signals,
            protection_signals=protection_signals,
            suppression_reason=suppression_reason,
            components=components,
        )
        matched_entries.append(entry)

        dp_id = str(decision.get("id", ""))
        for action in decision.get("recommended_actions", []) or []:
            if not isinstance(action, dict):
                continue
            recommended_actions.append({
                "type": action.get("type", ""),
                "goal": action.get("goal", ""),
                "decision_id": dp_id,
            })
        for evidence in decision.get("evidence_required", []) or []:
            evidence_required.append({
                "evidence": str(evidence),
                "decision_id": dp_id,
            })

    if not matched_entries:
        warnings.append("no decision point matched above threshold")
    elif not any(_is_strong(entry) for entry in matched_entries):
        warnings.append("matched decision points are all weak (score or confidence below strong threshold)")

    return BrokerResponse(
        matched_decision_points=matched_entries,
        recommended_actions=recommended_actions,
        evidence_required=evidence_required,
        warnings=warnings,
        protection_signals=protection_signals,
    )


__all__ = [
    "BrokerRequest",
    "BrokerResponse",
    "load_decision_points",
    "read_jsonl",
    "run_broker",
    "MATCH_THRESHOLD",
    "STRONG_SCORE_THRESHOLD",
    "STRONG_CONFIDENCE_THRESHOLD",
    "PROTECTION_CONFIDENCE_CAP",
    "DEFAULT_DECISION_POINT_PATHS",
    "PROTECTION_CONCEPTS",
    "RISK_CONCEPTS",
]
