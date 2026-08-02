"""Regression contracts for the knowledge-ingestion specification gaps."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

import pytest

from knowledge.contracts import CrawlPolicy, FetchResponse, SourceSnapshot
from knowledge.crawler import WikiCrawler, canonicalize_url
from knowledge.extractor import CandidateExtractor
from knowledge.ingestion import KnowledgeIngestion
from knowledge.quality import QualityGate
from knowledge.structural import parse_html_to_blocks


@dataclass
class MappingFetcher:
    pages: dict[str, str]

    def __post_init__(self) -> None:
        self.calls: list[str] = []

    def __call__(self, url: str, *, max_bytes: int, **kwargs: object) -> FetchResponse:
        self.calls.append(url)
        return FetchResponse(
            url=url,
            status_code=200,
            headers={"content-type": "text/html"},
            body=self.pages[url].encode("utf-8"),
        )


@dataclass
class OneCardBackend:
    model_id: str = "fake-llm-v1"

    def generate(
        self,
        snapshot: SourceSnapshot,
        blocks: list[object],
        *,
        prompt_id: str,
        prompt_text: str,
    ) -> list[dict[str, object]]:
        return [
            {
                "statement": "Reject mismatched interface tokens before dispatch.",
                "knowledge_type": "validation",
                "applicability": ["an interface token protects the operation"],
                "invalid_when": ["another authenticated channel validates the caller"],
                "evidence_required": ["the token is compared before dispatch"],
                "recommended_actions": ["return an error before dispatch"],
                "source_refs": [
                    {
                        "snapshot_hash": snapshot.content_hash,
                        "block_id": blocks[0].block_id,
                    }
                ],
                "confidence": 0.8,
            }
        ]


def _policy(**kwargs: object) -> CrawlPolicy:
    return CrawlPolicy(
        allowed_host="wiki.example.test",
        allowed_path_prefixes=("/guide/",),
        max_pages=8,
        max_response_bytes=4096,
        **kwargs,
    )


def _jsonl(path: Path) -> list[dict[str, object]]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def test_incremental_ingestion_merges_old_and_new_snapshot_rows(tmp_path: Path) -> None:
    first_url = "https://wiki.example.test/guide/first"
    second_url = "https://wiki.example.test/guide/second"
    first_run = KnowledgeIngestion(
        policy=_policy(),
        fetcher=MappingFetcher({first_url: "<p>first</p>"}),
        llm_backend=OneCardBackend(),
        output_dir=tmp_path,
        prompt_id="template-v1",
        prompt_text="template contents v1",
    ).run([first_url])
    first_hash = first_run.crawl_result.snapshots[0].content_hash

    KnowledgeIngestion(
        policy=_policy(),
        fetcher=MappingFetcher(
            {
                first_url: "<p>first</p>",
                second_url: "<p>second</p>",
            }
        ),
        llm_backend=OneCardBackend(),
        output_dir=tmp_path,
        prompt_id="template-v1",
        prompt_text="template contents v1",
    ).run([first_url, second_url])

    rows = _jsonl(tmp_path / "sources" / "snapshots.jsonl")
    manifest = json.loads((tmp_path / "manifest.json").read_text(encoding="utf-8"))
    by_url = {row["url"]: row["content_hash"] for row in rows}
    assert by_url == {
        first_url: first_hash,
        second_url: hashlib.sha256(b"<p>second</p>").hexdigest(),
    }
    assert manifest["page_hashes"] == by_url


def test_quality_gate_quarantines_a_single_card_with_self_conflict() -> None:
    snapshot = SourceSnapshot.create(
        url="https://wiki.example.test/guide/token",
        parent_url=None,
        depth=0,
        status_code=200,
        headers={"content-type": "text/html"},
        raw_content=b"<p>token guidance</p>",
    )
    blocks = parse_html_to_blocks(snapshot, "<p>token guidance</p>")
    payload = OneCardBackend().generate(
        snapshot,
        blocks,
        prompt_id="template-v1",
        prompt_text="template contents v1",
    )[0]
    payload["applicability"] = ["  Interface Token Required  "]
    payload["invalid_when"] = ["interface   token required"]

    candidates = CandidateExtractor(
        OneCardBackend(),
        prompt_id="template-v1",
        prompt_text="template contents v1",
    ).extract(snapshot, blocks)
    candidates[0] = candidates[0].__class__(
        **{**candidates[0].__dict__, "applicability": ["  Interface Token Required  "],
           "invalid_when": ["interface   token required"]}
    )
    report = QualityGate().evaluate(candidates, blocks)

    assert report.accepted == []
    assert len(report.quarantine) == 1
    assert report.quarantine[0].reasons == ["conflicting applicability"]


@pytest.mark.parametrize(
    "effective_url",
    [
        "https://outside.example.test/guide/redirected",
        "https://wiki.example.test/private/redirected",
    ],
)
def test_crawler_rejects_disallowed_effective_fetch_url(effective_url: str) -> None:
    requested_url = "https://wiki.example.test/guide/start"

    def redirected_fetcher(url: str, *, max_bytes: int) -> FetchResponse:
        return FetchResponse(
            url=effective_url,
            status_code=200,
            headers={"content-type": "text/html"},
            body=b"<p>redirected</p>",
        )

    result = WikiCrawler(_policy(), redirected_fetcher).crawl([requested_url])

    assert result.snapshots == []
    assert result.failures[0]["error_code"] == "response_url_disallowed"
    assert result.failures[0]["response_url"] == effective_url


def test_canonicalize_invalid_port_is_not_collectable() -> None:
    try:
        canonical = canonicalize_url("https://wiki.example.test:invalid/guide/token")
    except ValueError:
        canonical = "raised"

    assert canonical is None


def test_crawler_records_malformed_link_as_a_structured_failure() -> None:
    root = "https://wiki.example.test/guide/start"
    fetcher = MappingFetcher(
        {root: '<a href="https://wiki.example.test:invalid/guide/token">bad</a>'}
    )
    try:
        result = WikiCrawler(_policy(), fetcher).crawl([root])
    except ValueError:
        result = None

    assert result is not None
    assert result.failures == [
        {
            "schema_version": "1.0",
            "url": "https://wiki.example.test:invalid/guide/token",
            "depth": 1,
            "error_code": "invalid_url",
            "message": "URL is not a canonical HTTP(S) URL",
        }
    ]


def test_structural_span_indexes_saved_non_ascii_snapshot_text() -> None:
    raw_text = "<p>安全检查</p>"
    snapshot = SourceSnapshot.create(
        url="https://wiki.example.test/guide/unicode",
        parent_url=None,
        depth=0,
        status_code=200,
        headers={"content-type": "text/html"},
        raw_content=raw_text.encode("utf-8"),
    )
    blocks = parse_html_to_blocks(snapshot, snapshot.raw_content.decode("utf-8"))

    assert len(blocks) == 1
    block = blocks[0]
    persisted_text = snapshot.raw_content.decode("utf-8")
    assert persisted_text[block.source_span.start : block.source_span.end] == block.text
    assert block.text == "安全检查"


def test_crawl_policy_exposes_robots_retry_and_timeout_controls() -> None:
    fields = CrawlPolicy.__dataclass_fields__

    assert {"robots_policy", "max_retries", "retry_delay_seconds", "fetch_timeout_seconds"} <= set(fields)


def test_crawler_audits_robots_retry_failures_and_timeout_without_network() -> None:
    url = "https://wiki.example.test/guide/retry"
    sleeps: list[float] = []

    @dataclass
    class FlakyFetcher:
        calls: int = 0
        timeouts: list[float] | None = None

        def __post_init__(self) -> None:
            self.timeouts = []

        def __call__(
            self,
            requested_url: str,
            *,
            max_bytes: int,
            timeout_seconds: float,
        ) -> FetchResponse:
            self.calls += 1
            self.timeouts.append(timeout_seconds)
            if self.calls == 1:
                raise OSError("temporary offline failure")
            return FetchResponse(
                url=requested_url,
                status_code=200,
                headers={"content-type": "text/html"},
                body=b"<p>retried</p>",
            )

    fetcher = FlakyFetcher()
    try:
        crawler = WikiCrawler(
            _policy(
                robots_policy="require_allow",
                max_retries=1,
                retry_delay_seconds=0.25,
                fetch_timeout_seconds=4.5,
            ),
            fetcher,
            robots_checker=lambda _: True,
            sleep=sleeps.append,
        )
    except TypeError:
        crawler = None

    assert crawler is not None
    result = crawler.crawl([url])
    assert fetcher.calls == 2
    assert fetcher.timeouts == [4.5, 4.5]
    assert sleeps == [0.25]
    assert result.snapshots[0].fetch_metadata == {
        "robots_policy": "require_allow",
        "robots_allowed": True,
        "timeout_seconds": 4.5,
        "attempts": 2,
        "retry_delays": [0.25],
    }

    denied = WikiCrawler(
        _policy(robots_policy="require_allow"),
        MappingFetcher({url: "<p>must not fetch</p>"}),
        robots_checker=lambda _: False,
        sleep=lambda _: None,
    ).crawl([url])
    assert denied.snapshots == []
    assert denied.failures[0]["error_code"] == "robots_denied"


def test_manifest_contains_real_digests_and_stable_prompt_hash(tmp_path: Path) -> None:
    url = "https://wiki.example.test/guide/digests"
    KnowledgeIngestion(
        policy=_policy(),
        fetcher=MappingFetcher({url: "<p>digest</p>"}),
        llm_backend=OneCardBackend(),
        output_dir=tmp_path,
        prompt_id="template-v1",
        prompt_text="digest template v1",
    ).run([url])

    manifest = json.loads((tmp_path / "manifest.json").read_text(encoding="utf-8"))
    accepted_path = tmp_path / "cards" / "accepted.jsonl"
    assert manifest.get("prompt_hash") == hashlib.sha256(
        b"digest template v1"
    ).hexdigest()
    assert manifest["artifact_hashes"]["cards/accepted.jsonl"] == hashlib.sha256(
        accepted_path.read_bytes()
    ).hexdigest()


@pytest.mark.parametrize("statement", ["", "   \t\n "])
def test_quality_gate_rejects_empty_or_whitespace_statement(statement: str) -> None:
    snapshot = SourceSnapshot.create(
        url="https://wiki.example.test/guide/empty",
        parent_url=None,
        depth=0,
        status_code=200,
        headers={"content-type": "text/html"},
        raw_content=b"<p>source</p>",
    )
    blocks = parse_html_to_blocks(snapshot, "<p>source</p>")
    payload = OneCardBackend().generate(
        snapshot,
        blocks,
        prompt_id="template-v1",
        prompt_text="template contents v1",
    )[0]
    payload["statement"] = statement

    candidates = CandidateExtractor(
        type(
            "Backend",
            (),
            {"model_id": "fake-llm-v1", "generate": lambda *_args, **_kwargs: [payload]},
        )(),
        prompt_id="template-v1",
        prompt_text="template contents v1",
    ).extract(snapshot, blocks)
    report = QualityGate().evaluate(candidates, blocks)

    assert report.accepted == []
    assert report.rejected[0].reasons == ["statement"]
