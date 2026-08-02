"""P1/P2 regression contracts for the offline knowledge pipeline."""

from __future__ import annotations

from dataclasses import dataclass, replace
import json
from pathlib import Path

import pytest

from knowledge.contracts import CrawlPolicy, FetchResponse, SourceSnapshot
from knowledge.crawler import WikiCrawler
from knowledge.extractor import CandidateExtractor
from knowledge.ingestion import KnowledgeIngestion
from knowledge.quality import QualityGate
from knowledge.store import CanonicalStore
from knowledge.structural import parse_html_to_blocks


def _policy(**kwargs: object) -> CrawlPolicy:
    return CrawlPolicy(
        allowed_host="wiki.example.test",
        allowed_path_prefixes=("/guide/",),
        max_pages=4,
        max_response_bytes=4096,
        **kwargs,
    )


def _valid_payload(
    snapshot: SourceSnapshot,
    block_id: str,
    *,
    confidence: object = 0.8,
    source_snapshot_hash: str | None = None,
) -> dict[str, object]:
    return {
        "statement": "Validate protected input before dispatch.",
        "knowledge_type": "validation",
        "applicability": ["protected operation"],
        "invalid_when": ["none"],
        "evidence_required": ["source evidence"],
        "recommended_actions": ["reject invalid input"],
        "source_refs": [
            {
                "snapshot_hash": source_snapshot_hash or snapshot.content_hash,
                "block_id": block_id,
            }
        ],
        "confidence": confidence,
    }


def _snapshot_and_blocks() -> tuple[SourceSnapshot, list[object]]:
    snapshot = SourceSnapshot.create(
        url="https://wiki.example.test/guide/source",
        parent_url=None,
        depth=0,
        status_code=200,
        headers={"content-type": "text/html"},
        raw_content=b"<p>source</p>",
    )
    return snapshot, parse_html_to_blocks(snapshot, "<p>source</p>")


def test_non_default_port_is_denied_unless_explicitly_allowed() -> None:
    url = "https://wiki.example.test:8443/guide/port"
    calls: list[str] = []

    def fetcher(requested_url: str, *, max_bytes: int) -> FetchResponse:
        calls.append(requested_url)
        return FetchResponse(url=requested_url, status_code=200, headers={}, body=b"<p>port</p>")

    denied = WikiCrawler(_policy(), fetcher).crawl([url])
    assert calls == []
    assert denied.blocked_urls == [url]
    allowed = WikiCrawler(_policy(allow_ports=(8443,)), fetcher).crawl([url])
    assert [snapshot.url for snapshot in allowed.snapshots] == [url]


def test_quality_rejects_reference_from_another_snapshot() -> None:
    first, first_blocks = _snapshot_and_blocks()
    second = SourceSnapshot.create(
        url="https://wiki.example.test/guide/second",
        parent_url=None,
        depth=0,
        status_code=200,
        headers={},
        raw_content=b"<p>second</p>",
    )
    second_blocks = parse_html_to_blocks(second, "<p>second</p>")

    @dataclass
    class Backend:
        model_id: str = "fake"

        def generate(self, snapshot, blocks, *, prompt_id, prompt_text):
            return [_valid_payload(snapshot, second_blocks[0].block_id, source_snapshot_hash=second.content_hash)]

    candidates = CandidateExtractor(Backend(), prompt_id="cross", prompt_text="local only").extract(first, first_blocks)
    report = QualityGate().evaluate(candidates, first_blocks + second_blocks)
    assert report.accepted == []
    assert report.rejected[0].reasons == ["source_snapshot_mismatch"]


def test_store_rejects_snapshot_with_forged_content_hash(tmp_path: Path) -> None:
    snapshot = SourceSnapshot.create(
        url="https://wiki.example.test/guide/hash",
        parent_url=None,
        depth=0,
        status_code=200,
        headers={},
        raw_content=b"<p>real bytes</p>",
    )
    forged = replace(snapshot, content_hash="0" * 64)
    with pytest.raises(ValueError, match="content_hash"):
        CanonicalStore(tmp_path).write_sources([forged])
    assert not (tmp_path / "sources" / "raw" / ("0" * 64 + ".html")).exists()


@pytest.mark.parametrize("confidence", [float("nan"), float("inf"), -0.1, 1.1])
def test_quality_rejects_nonfinite_or_out_of_range_confidence(confidence: float) -> None:
    snapshot, blocks = _snapshot_and_blocks()

    @dataclass
    class Backend:
        model_id: str = "fake"

        def generate(self, _snapshot, _blocks, *, prompt_id, prompt_text):
            return [_valid_payload(snapshot, blocks[0].block_id, confidence=confidence)]

    candidates = CandidateExtractor(Backend(), prompt_id="confidence", prompt_text="bounded").extract(snapshot, blocks)
    report = QualityGate().evaluate(candidates, blocks)
    assert report.accepted == []
    assert report.rejected[0].reasons == ["confidence"]


def test_store_json_output_disallows_nan(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        CanonicalStore._write_jsonl(tmp_path / "cards.jsonl", [{"confidence": float("nan")}])


@pytest.mark.parametrize("value", [float("nan"), float("inf")])
def test_store_manifest_rejects_nonfinite_json_values(tmp_path: Path, value: float) -> None:
    with pytest.raises(ValueError):
        CanonicalStore(tmp_path).write_manifest({"schema_version": "1.0", "value": value})


def test_identical_ingestions_have_stable_artifacts_and_reproducible_manifest(tmp_path: Path) -> None:
    url = "https://wiki.example.test/guide/reproducible"

    @dataclass
    class Fetcher:
        def __call__(self, requested_url, *, max_bytes, **kwargs):
            return FetchResponse(url=requested_url, status_code=200, headers={}, body=b"<p>reproducible</p>")

    @dataclass
    class Backend:
        model_id: str = "fake"

        def generate(self, snapshot, blocks, *, prompt_id, prompt_text):
            return [_valid_payload(snapshot, blocks[0].block_id)]

    def ingest(output_dir: Path) -> dict[str, object]:
        KnowledgeIngestion(
            policy=_policy(),
            fetcher=Fetcher(),
            llm_backend=Backend(),
            output_dir=output_dir,
            prompt_id="repro",
            prompt_text="reproducible prompt",
        ).run([url])
        return json.loads((output_dir / "manifest.json").read_text(encoding="utf-8"))

    first = ingest(tmp_path / "first")
    second = ingest(tmp_path / "second")
    first_reproducible = dict(first)
    second_reproducible = dict(second)
    first_reproducible.pop("run_metadata", None)
    second_reproducible.pop("run_metadata", None)
    assert first["artifact_hashes"] == second["artifact_hashes"]
    assert first_reproducible == second_reproducible


def test_fetch_adapter_handles_legacy_signature_and_internal_typeerror() -> None:
    url = "https://wiki.example.test/guide/fetcher"

    @dataclass
    class Legacy:
        def __post_init__(self):
            self.calls = 0

        def __call__(self, requested_url, *, max_bytes):
            self.calls += 1
            return FetchResponse(url=requested_url, status_code=200, headers={}, body=b"<p>legacy</p>")

    legacy = Legacy()
    assert [snapshot.url for snapshot in WikiCrawler(_policy(), legacy).crawl([url]).snapshots] == [url]
    assert legacy.calls == 1

    @dataclass
    class Broken:
        def __post_init__(self):
            self.calls = 0

        def __call__(self, requested_url, *, max_bytes, timeout_seconds):
            self.calls += 1
            raise TypeError("internal fetcher type error")

    broken = Broken()
    result = WikiCrawler(_policy(max_retries=3), broken, sleep=lambda _: None).crawl([url])
    assert broken.calls == 1
    assert result.failures[0]["error_code"] == "fetch_error"
    assert result.failures[0]["message"] == "internal fetcher type error"
