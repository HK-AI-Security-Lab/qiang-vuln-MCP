from __future__ import annotations

import re
from typing import Any

from pipeline.contracts import DecisionPoint


TOOL_ACTION_TYPES = {
    "AST_PATTERN",
    "CALL_GRAPH_TRAVERSAL",
    "TAINT_QUERY",
    "DATAFLOW_QUERY",
    "CFG_DOMINATOR_CHECK",
    "STATE_MACHINE_EXTRACTION",
    "LIFECYCLE_ANALYSIS",
    "PATCH_DIFF_ANALYSIS",
    "FUZZ_HARNESS_GENERATION",
    "CODEQL_QUERY",
    "SEMGREP_RULE",
    "CUSTOM_STATIC_ANALYZER",
}


def _get_value(item: Any, key: str, default: Any = None) -> Any:
    if isinstance(item, dict):
        return item.get(key, default)
    return getattr(item, key, default)


def _extract_cve_id(text: str) -> str:
    match = re.search(r"CVE-\d{4}-\d{4,7}", text, flags=re.IGNORECASE)
    return match.group(0).upper() if match else ""


def _source_refs(chunk: Any, text: str) -> list[str]:
    refs = sorted({match.group(0).upper() for match in re.finditer(r"CVE-\d{4}-\d{4,7}:S\d+", text, re.I)})
    if refs:
        return refs

    cve_id = _extract_cve_id(text) or _extract_cve_id(str(_get_value(chunk, "section", "")))
    if cve_id:
        return [f"{cve_id}:chunk:{_get_value(chunk, 'chunk_id', 'unknown')}"]
    return [f"{_get_value(chunk, 'doc_id', 'doc-unknown')}:{_get_value(chunk, 'chunk_id', 'chunk-unknown')}"]


def _make_action(action_type: str, goal: str) -> dict[str, str]:
    if action_type not in TOOL_ACTION_TYPES:
        raise ValueError(f"Unsupported ToolAction type: {action_type}")
    return {"type": action_type, "goal": goal}


def _build_underflow_point(chunk: Any, text: str, cve_id: str, refs: list[str]) -> DecisionPoint:
    return DecisionPoint(
        id=f"dp-{cve_id or _get_value(chunk, 'chunk_id', 'unknown')}-underflow-001",
        cve_id=cve_id,
        source_refs=refs,
        subsystem="Linux kernel fs_context / legacy_parse_param",
        vuln_type="integer_underflow_oob_write",
        trigger_observation="length check exists before copying user-controlled parameter into fixed-size buffer",
        hypothesis="length check may be bypassed by integer underflow or wraparound, allowing out-of-bounds write",
        recommended_actions=[
            _make_action("DATAFLOW_QUERY", "trace user-controlled parameter length and accumulated size into guard and copy sink"),
            _make_action("CFG_DOMINATOR_CHECK", "verify whether the guard dominates and correctly constrains the copy sink"),
            _make_action("AST_PATTERN", "detect subtraction-based remaining-size check before copy into fixed-size buffer"),
            _make_action("CUSTOM_STATIC_ANALYZER", "check unsigned underflow or wraparound in limit - constant - size expression"),
        ],
        evidence_required=[
            "user-controlled parameter length",
            "length check expression",
            "subtraction can underflow or wrap when accumulated size crosses threshold",
            "arithmetic underflow or overflow possibility",
            "sink location",
            "guard does not correctly constrain sink",
            "attacker can repeatedly grow accumulated size before triggering underflow",
        ],
        deprioritize_when=[
            "addition-based upper-bound check constrains size plus length before copy",
            "size is proven bounded below the underflow threshold before subtraction",
            "copy sink is unreachable after failed guard",
        ],
        confidence=0.88 if cve_id == "CVE-2022-0185" else 0.72,
    )


def _build_unescape_heap_point(chunk: Any, text: str, cve_id: str, refs: list[str]) -> DecisionPoint:
    return DecisionPoint(
        id=f"dp-{cve_id or _get_value(chunk, 'chunk_id', 'unknown')}-arg-unescape-001",
        cve_id=cve_id,
        source_refs=refs,
        subsystem="command-line argument parsing / unescape handling",
        vuln_type="argument_unescape_heap_overflow",
        trigger_observation="command-line argument unescaping copies attacker-controlled bytes into a heap buffer after mode flags allow shell-mode parsing without prior escaping",
        hypothesis="argument unescape and size calculation mismatch may cause heap buffer overflow or off-by-one write",
        recommended_actions=[
            _make_action("DATAFLOW_QUERY", "trace attacker-controlled argv bytes into unescape and heap copy sink"),
            _make_action("AST_PATTERN", "find loops that remove backslash escapes while copying to a fixed or pre-sized heap buffer"),
            _make_action("CFG_DOMINATOR_CHECK", "verify escaping, mode checks, and size calculation dominate the unescape sink"),
            _make_action("CUSTOM_STATIC_ANALYZER", "check trailing backslash and off-by-one cases in unescape length accounting"),
        ],
        evidence_required=[
            "user-controlled command-line argument reaches unescape logic",
            "mode flags allow unescape path without prior escaping",
            "heap buffer size is calculated before unescape copy",
            "trailing backslash or escape sequence changes copied byte count",
            "copy sink can write beyond allocated heap buffer",
        ],
        deprioritize_when=[
            "all command arguments are escaped before unescape path",
            "mode flags prevent edit shell-mode mismatch",
            "size calculation accounts for worst-case unescaped output including trailing backslash",
        ],
        confidence=0.80,
    )


def _build_decoder_table_point(chunk: Any, text: str, cve_id: str, refs: list[str]) -> DecisionPoint:
    return DecisionPoint(
        id=f"dp-{cve_id or _get_value(chunk, 'chunk_id', 'unknown')}-decoder-table-001",
        cve_id=cve_id,
        source_refs=refs,
        subsystem="image decoder table construction",
        vuln_type="decoder_table_heap_overflow",
        trigger_observation="crafted image bitstream controls table construction that writes into a pre-sized heap buffer",
        hypothesis="decoder table construction may write past fixed or pre-calculated allocation, causing heap out-of-bounds write",
        recommended_actions=[
            _make_action("DATAFLOW_QUERY", "trace attacker-controlled image table parameters into size calculation and table write sink"),
            _make_action("AST_PATTERN", "find table construction writes into buffers allocated from fixed or pre-calculated sizes"),
            _make_action("CUSTOM_STATIC_ANALYZER", "compare required table size against allocated capacity before writes"),
            _make_action("FUZZ_HARNESS_GENERATION", "generate malformed or unbalanced table streams to stress decoder table construction"),
        ],
        evidence_required=[
            "crafted image input controls Huffman table parameters",
            "allocation size is fixed or pre-calculated before table construction",
            "table construction writes entries into heap buffer",
            "required table size can exceed allocated capacity",
            "guard or first-pass sizing is missing before writes",
        ],
        deprioritize_when=[
            "decoder performs first-pass size calculation before writing table entries",
            "allocation grows or rejects stream when required table size exceeds capacity",
            "table construction bounds every write against remaining capacity",
        ],
        confidence=0.80,
    )


def _build_path_traversal_point(chunk: Any, text: str, cve_id: str, refs: list[str]) -> DecisionPoint:
    return DecisionPoint(
        id=f"dp-{cve_id or _get_value(chunk, 'chunk_id', 'unknown')}-path-traversal-001",
        cve_id=cve_id,
        source_refs=refs,
        subsystem="path normalization and filesystem mapping",
        vuln_type="path_traversal_normalization_bypass",
        trigger_observation="URL path normalization maps encoded traversal sequences to filesystem paths before access control guarantees document-root containment",
        hypothesis="incomplete path normalization may allow path traversal outside configured directories and file disclosure or RCE",
        recommended_actions=[
            _make_action("DATAFLOW_QUERY", "trace request URI path through decoding, normalization, alias mapping, and filesystem open sink"),
            _make_action("AST_PATTERN", "find normalization logic that handles dot-dot segments before fully decoding encoded dots or slashes"),
            _make_action("CFG_DOMINATOR_CHECK", "verify containment and access checks dominate filesystem mapping or open sinks"),
            _make_action("CUSTOM_STATIC_ANALYZER", "check encoded traversal variants against normalization logic"),
        ],
        evidence_required=[
            "remote request path is attacker controlled",
            "encoded traversal sequence reaches path normalization",
            "normalization fails to fully collapse or reject dot-dot traversal",
            "filesystem mapping can escape document root or Alias directory",
            "access control does not deny files outside configured directory before sink",
        ],
        deprioritize_when=[
            "normalization fully decodes and rejects traversal before mapping",
            "canonicalized path containment check dominates filesystem open",
            "default directory protection denies access outside document root",
        ],
        confidence=0.80,
    )


def _build_cow_point(chunk: Any, text: str, cve_id: str, refs: list[str]) -> DecisionPoint:
    return DecisionPoint(
        id=f"dp-{cve_id or _get_value(chunk, 'chunk_id', 'unknown')}-cow-race-001",
        cve_id=cve_id,
        source_refs=refs,
        subsystem="Linux kernel memory management / copy-on-write",
        vuln_type="cow_race_unauthorized_write",
        trigger_observation="read-only private memory mapping can be reached by a write path while another path invalidates or discards the mapped page",
        hypothesis="COW breakage race may allow unauthorized write to protected mapping",
        recommended_actions=[
            _make_action("CALL_GRAPH_TRAVERSAL", "trace write path from user-triggered write interface to COW or page fault handling"),
            _make_action("LIFECYCLE_ANALYSIS", "analyze mapping page lifecycle across invalidation and write or refault sequence"),
            _make_action("CUSTOM_STATIC_ANALYZER", "check whether COW state transition is protected atomically against concurrent invalidation and write"),
        ],
        evidence_required=[
            "mapping is private and read-only",
            "write path can target the mapped region",
            "write path races with COW handling",
            "COW state is not atomically protected",
            "attacker-controlled write reaches protected mapping",
        ],
        deprioritize_when=[
            "mapping is not private or read-only",
            "write path cannot target the mapping",
            "COW transition is guarded by verified locking or atomic state check",
        ],
        confidence=0.86 if cve_id == "CVE-2016-5195" else 0.72,
    )


def _build_fragment_point(chunk: Any, text: str, cve_id: str, refs: list[str]) -> DecisionPoint:
    return DecisionPoint(
        id=f"dp-{cve_id or _get_value(chunk, 'chunk_id', 'unknown')}-fragments-001",
        cve_id=cve_id,
        source_refs=refs,
        subsystem="Linux kernel IPv4/IPv6 fragment reassembly",
        vuln_type="fragment_reassembly_resource_exhaustion",
        trigger_observation="fragmented packets enter a reassembly queue with attacker-controlled offsets or overlap patterns",
        hypothesis="crafted fragments may cause expensive reassembly and uncontrolled resource consumption",
        recommended_actions=[
            _make_action("STATE_MACHINE_EXTRACTION", "model fragment queue states, insertion, overlap handling, timeout, and completion transitions"),
            _make_action("CUSTOM_STATIC_ANALYZER", "inspect reassembly algorithm complexity and queue growth conditions under adversarial fragments"),
            _make_action("FUZZ_HARNESS_GENERATION", "generate fragment sequences with random offsets, overlaps, missing final fragment, and low-rate delivery"),
        ],
        evidence_required=[
            "fragment queue growth condition",
            "reassembly algorithm complexity under random offsets or overlaps",
            "attacker can control fragment pattern remotely",
            "rate limit, queue limit, memory threshold, and timeout behavior",
        ],
        deprioritize_when=[
            "fragment queue has strict low bound and timeout verified",
            "overlapping or random-offset fragments are discarded early",
            "algorithm uses bounded or logarithmic data structure with verified limits",
        ],
        confidence=0.84 if cve_id == "CVE-2018-5391" else 0.70,
    )


def _classify_decision_kind(text: str) -> str:
    lower = text.lower()
    if _looks_like_normal_or_mitigated_description(lower):
        return ""
    if any(term in lower for term in ["sudoedit", "unescape", "backslash", "user_args"]):
        return "arg_unescape"
    if any(term in lower for term in ["huffman", "buildhuffmantable", "libwebp", "webp image"]):
        return "decoder_table"
    if any(term in lower for term in ["path traversal", ".%2e", "%2e%2e", "document root", "path normalization"]):
        return "path_traversal"
    if any(term in lower for term in ["cow", "copy-on-write", "copy on write", "madvise", "read-only memory"]):
        return "cow"
    if any(term in lower for term in ["fragment", "reassembly", "random offsets", "ip fragments"]):
        return "fragment"
    if any(term in lower for term in ["underflow", "wraparound", "length check", "page_size", "out-of-bounds"]):
        return "underflow"
    return ""


def _looks_like_normal_or_mitigated_description(lower_text: str) -> bool:
    if "cve-" in lower_text:
        return False
    safe_markers = [
        "normal ",
        "protected by",
        "atomic state checks",
        "cannot modify",
        "bounded queues",
        "timeouts",
        "overlap rejection",
        "fully decodes",
        "rejects traversal",
        "before filesystem open",
        "avoid resource exhaustion",
    ]
    return any(marker in lower_text for marker in safe_markers)


def extract_decision_points(chunks: list[Any]) -> list[DecisionPoint]:
    decision_points: list[DecisionPoint] = []
    seen: set[tuple[str, str]] = set()

    def _has_exact_source_ref(chunk: Any) -> bool:
        text = f"{_get_value(chunk, 'section', '')}\n{_get_value(chunk, 'chunk_text', '')}"
        return bool(re.search(r"CVE-\d{4}-\d{4,7}:S\d+", text, flags=re.I))

    ordered_chunks = sorted(chunks, key=lambda item: 0 if _has_exact_source_ref(item) else 1)

    for chunk in ordered_chunks:
        section = str(_get_value(chunk, "section", "") or "")
        text = f"{section}\n{_get_value(chunk, 'chunk_text', '')}"
        kind = _classify_decision_kind(text)
        if not kind:
            continue

        cve_id = _extract_cve_id(text)
        refs = _source_refs(chunk, text)
        key = (cve_id or str(_get_value(chunk, "chunk_id", "")), kind)
        if key in seen:
            continue
        seen.add(key)

        if kind == "arg_unescape":
            decision_points.append(_build_unescape_heap_point(chunk, text, cve_id, refs))
        elif kind == "decoder_table":
            decision_points.append(_build_decoder_table_point(chunk, text, cve_id, refs))
        elif kind == "path_traversal":
            decision_points.append(_build_path_traversal_point(chunk, text, cve_id, refs))
        elif kind == "cow":
            decision_points.append(_build_cow_point(chunk, text, cve_id, refs))
        elif kind == "fragment":
            decision_points.append(_build_fragment_point(chunk, text, cve_id, refs))
        elif kind == "underflow":
            decision_points.append(_build_underflow_point(chunk, text, cve_id, refs))

    return decision_points
