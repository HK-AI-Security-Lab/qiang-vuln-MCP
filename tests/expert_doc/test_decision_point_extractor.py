from __future__ import annotations

from pipeline.contracts import SemanticChunk


def test_extract_decision_points_from_cve_underflow_chunk() -> None:
    from expert_doc.decision_point_extractor import extract_decision_points

    chunks = [
        SemanticChunk(
            chunk_id="chk-0001",
            doc_id="doc-0001",
            section="CVE-2022-0185:S2",
            chunk_text=(
                "The vulnerable check is if (len > PAGE_SIZE - 2 - size), and if size >= 4095, "
                "unsigned subtraction underflows to a huge value so the check does not trigger. "
                "After the underflow, the attacker may write data out of bounds."
            ),
        )
    ]

    decision_points = extract_decision_points(chunks)

    assert len(decision_points) >= 1
    item = decision_points[0]
    assert item.cve_id == "CVE-2022-0185"
    assert item.source_refs
    assert item.trigger_observation
    assert "underflow" in item.hypothesis.lower()
    assert item.recommended_actions
    assert {action["type"] for action in item.recommended_actions} & {
        "DATAFLOW_QUERY",
        "AST_PATTERN",
        "CUSTOM_STATIC_ANALYZER",
    }
    assert item.evidence_required
    assert any("length" in evidence.lower() for evidence in item.evidence_required)
    assert item.deprioritize_when


def test_extract_decision_points_from_holdout_vulnerability_patterns() -> None:
    from expert_doc.decision_point_extractor import extract_decision_points

    chunks = [
        SemanticChunk(
            chunk_id="chk-0001",
            doc_id="doc-0001",
            section="CVE-2021-3156:S3",
            chunk_text=(
                "The unescape code can read beyond the last character if it ends with an unescaped "
                "backslash. sudoedit -s can set shell mode without the earlier escaping step, and "
                "set_cmnd copies command-line arguments into the heap buffer user_args."
            ),
        ),
        SemanticChunk(
            chunk_id="chk-0002",
            doc_id="doc-0002",
            section="CVE-2023-4863:S3",
            chunk_text=(
                "Vulnerable libwebp versions use pre-calculated fixed buffer sizes for Huffman tables "
                "and construct tables directly into that heap allocation in BuildHuffmanTable."
            ),
        ),
        SemanticChunk(
            chunk_id="chk-0003",
            doc_id="doc-0003",
            section="CVE-2021-41773:S3",
            chunk_text=(
                "URL encoding of traversal characters such as .%2e/ can bypass dot-dot checks because "
                "Apache path normalization fails to fully decode and recognize the traversal sequence."
            ),
        ),
    ]

    decision_points = extract_decision_points(chunks)
    vuln_types = {item.vuln_type for item in decision_points}

    assert "argument_unescape_heap_overflow" in vuln_types
    assert "decoder_table_heap_overflow" in vuln_types
    assert "path_traversal_normalization_bypass" in vuln_types
    assert all(item.source_refs for item in decision_points)
    assert all(item.recommended_actions for item in decision_points)


def test_normal_security_descriptions_do_not_emit_strong_decision_points() -> None:
    from expert_doc.decision_point_extractor import extract_decision_points

    chunks = [
        SemanticChunk(
            chunk_id="chk-0001",
            doc_id="doc-0001",
            section="Normal memory management",
            chunk_text=(
                "Private read-only mappings use normal COW handling. COW transitions are protected "
                "by locking and atomic state checks, so the write path cannot modify the original mapping."
            ),
        ),
        SemanticChunk(
            chunk_id="chk-0002",
            doc_id="doc-0002",
            section="Normal fragment reassembly",
            chunk_text=(
                "Fragment reassembly uses bounded queues, timeouts, and overlap rejection to avoid "
                "resource exhaustion under random offsets."
            ),
        ),
        SemanticChunk(
            chunk_id="chk-0003",
            doc_id="doc-0003",
            section="Normal path normalization",
            chunk_text=(
                "Path normalization fully decodes encoded dot-dot sequences and rejects traversal "
                "before filesystem open."
            ),
        ),
    ]

    decision_points = extract_decision_points(chunks)

    assert all(item.confidence < 0.5 for item in decision_points)
