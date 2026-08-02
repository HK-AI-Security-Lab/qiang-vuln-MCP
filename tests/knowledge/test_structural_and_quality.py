"""Contract tests for deterministic parsing and knowledge-card governance."""

from __future__ import annotations

from dataclasses import dataclass

from knowledge.contracts import SourceSnapshot
from knowledge.extractor import CandidateExtractor
from knowledge.quality import QualityGate
from knowledge.structural import parse_html_to_blocks


@dataclass
class FakeLLMBackend:
    payloads: list[dict[str, object]]
    model_id: str = "fake-llm-v1"

    def generate(
        self,
        snapshot: SourceSnapshot,
        blocks: list[object],
        *,
        prompt_id: str,
        prompt_text: str,
    ) -> list[dict[str, object]]:
        return self.payloads


def _snapshot() -> SourceSnapshot:
    return SourceSnapshot.create(
        url="https://wiki.example.test/guide/token",
        parent_url=None,
        depth=0,
        status_code=200,
        headers={"content-type": "text/html"},
        raw_content=b"<html>fixture</html>",
    )


def _blocks(snapshot: SourceSnapshot):
    return parse_html_to_blocks(
        snapshot,
        """
        <html><body>
          <h1>Token Validation</h1>
          <p>Read and compare the caller token before dispatch.</p>
          <pre><code>if (token != descriptor) { return ERR; }</code></pre>
          <table>
            <tr><th>Condition</th><th>Action</th></tr>
            <tr><td>Token mismatch</td><td>Reject</td></tr>
          </table>
          <h2>Exceptions</h2>
          <p>Trusted local calls use a separate authenticated channel.</p>
        </body></html>
        """,
    )


def _valid_payload(snapshot: SourceSnapshot, block_id: str) -> dict[str, object]:
    return {
        "statement": "Compare the caller token before dispatching a protected operation.",
        "knowledge_type": "validation",
        "applicability": ["the operation is protected by an interface token"],
        "invalid_when": ["a separately authenticated local channel is explicitly guaranteed"],
        "evidence_required": ["the token is read before dispatch"],
        "recommended_actions": ["reject mismatched tokens before the dispatch switch"],
        "source_refs": [
            {
                "snapshot_hash": snapshot.content_hash,
                "block_id": block_id,
            }
        ],
        "confidence": 0.9,
    }


def test_html_parser_preserves_heading_path_blocks_and_stable_source_spans() -> None:
    snapshot = _snapshot()
    blocks = _blocks(snapshot)
    repeated = _blocks(snapshot)

    assert [block.block_type for block in blocks] == [
        "paragraph",
        "code",
        "table",
        "paragraph",
    ]
    assert blocks[0].heading_path == ("Token Validation",)
    assert blocks[-1].heading_path == ("Token Validation", "Exceptions")
    assert "token != descriptor" in blocks[1].text
    assert "Token mismatch" in blocks[2].text
    assert all(block.source_span.start < block.source_span.end for block in blocks)
    assert [
        (block.block_id, block.source_span.start, block.source_span.end) for block in blocks
    ] == [
        (block.block_id, block.source_span.start, block.source_span.end)
        for block in repeated
    ]


def test_quality_gate_rejects_llm_candidate_without_a_source_block() -> None:
    snapshot = _snapshot()
    blocks = _blocks(snapshot)
    payload = _valid_payload(snapshot, blocks[0].block_id)
    payload["source_refs"] = []

    candidates = CandidateExtractor(
        FakeLLMBackend([payload]),
        prompt_id="token-guidance-v1",
        prompt_text="token validation prompt",
    ).extract(snapshot, blocks)
    report = QualityGate().evaluate(candidates, blocks)

    assert report.accepted == []
    assert len(report.rejected) == 1
    assert "source_refs" in report.rejected[0].reasons


def test_quality_gate_accepts_executable_candidate_with_valid_source_reference() -> None:
    snapshot = _snapshot()
    blocks = _blocks(snapshot)
    candidates = CandidateExtractor(
        FakeLLMBackend([_valid_payload(snapshot, blocks[0].block_id)]),
        prompt_id="token-guidance-v1",
        prompt_text="token validation prompt",
    ).extract(snapshot, blocks)

    report = QualityGate().evaluate(candidates, blocks)

    assert len(report.accepted) == 1
    card = report.accepted[0]
    assert card.schema_version == "1.0"
    assert card.source_refs[0].block_id == blocks[0].block_id
    assert card.recommended_actions == ["reject mismatched tokens before the dispatch switch"]


def test_quality_gate_rejects_source_reference_with_mismatched_snapshot_and_block() -> None:
    snapshot = _snapshot()
    blocks = _blocks(snapshot)
    other_snapshot = SourceSnapshot.create(
        url="https://wiki.example.test/guide/other",
        parent_url=None,
        depth=0,
        status_code=200,
        headers={"content-type": "text/html"},
        raw_content=b"<p>different source</p>",
    )
    other_blocks = parse_html_to_blocks(other_snapshot, "<p>different source</p>")
    payload = _valid_payload(snapshot, blocks[0].block_id)
    payload["source_refs"] = [
        {
            "snapshot_hash": other_snapshot.content_hash,
            "block_id": blocks[0].block_id,
        }
    ]
    candidates = CandidateExtractor(
        FakeLLMBackend([payload]),
        prompt_id="token-guidance-v1",
        prompt_text="token validation prompt",
    ).extract(snapshot, blocks)

    report = QualityGate().evaluate(candidates, blocks + other_blocks)

    assert report.accepted == []
    assert report.rejected[0].reasons == ["source_snapshot_mismatch"]


def test_quality_gate_suppresses_duplicate_cards_and_quarantines_conflicts() -> None:
    snapshot = _snapshot()
    blocks = _blocks(snapshot)
    duplicate = _valid_payload(snapshot, blocks[0].block_id)

    duplicate_candidates = CandidateExtractor(
        FakeLLMBackend([_valid_payload(snapshot, blocks[0].block_id), duplicate]),
        prompt_id="token-guidance-v1",
        prompt_text="token validation prompt",
    ).extract(snapshot, blocks)
    duplicate_report = QualityGate().evaluate(duplicate_candidates, blocks)
    assert len(duplicate_report.accepted) == 1
    assert len(duplicate_report.rejected) == 1
    assert "duplicate" in duplicate_report.rejected[0].reasons

    contradictory = _valid_payload(snapshot, blocks[2].block_id)
    contradictory["applicability"] = [
        "a separately authenticated local channel is explicitly guaranteed"
    ]
    contradictory["invalid_when"] = ["the operation is protected by an interface token"]
    conflict_candidates = CandidateExtractor(
        FakeLLMBackend([_valid_payload(snapshot, blocks[0].block_id), contradictory]),
        prompt_id="token-guidance-v1",
        prompt_text="token validation prompt",
    ).extract(snapshot, blocks)
    conflict_report = QualityGate().evaluate(conflict_candidates, blocks)

    assert conflict_report.accepted == []
    assert len(conflict_report.quarantine) == 2
    assert all("conflicting applicability" in card.reasons for card in conflict_report.quarantine)
