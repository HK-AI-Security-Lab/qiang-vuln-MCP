"""Second-review regression tests for knowledge ingestion contracts."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path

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


def _jsonl(path: Path) -> list[dict[str, object]]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


@dataclass
class StaticFetcher:
    body: bytes = b"<p>source</p>"

    def __call__(self, url: str, *, max_bytes: int, **kwargs: object) -> FetchResponse:
        return FetchResponse(
            url=url,
            status_code=200,
            headers={"content-type": "text/html"},
            body=self.body,
        )


@dataclass
class MultiStatusBackend:
    model_id: str = "fake-llm-v1"

    def generate(
        self,
        snapshot: SourceSnapshot,
        blocks: list[object],
        *,
        prompt_id: str,
        prompt_text: str = "",
    ) -> list[dict[str, object]]:
        source_ref = {
            "snapshot_hash": snapshot.content_hash,
            "block_id": blocks[0].block_id,
        }
        base = {
            "knowledge_type": "validation",
            "evidence_required": ["compare input before dispatch"],
            "recommended_actions": ["reject before dispatch"],
            "confidence": 0.8,
        }
        return [
            {
                **base,
                "statement": "Publish this accepted card.",
                "applicability": ["protected operation"],
                "invalid_when": ["none"],
                "source_refs": [source_ref],
            },
            {
                **base,
                "statement": "Quarantine this self-conflicting card.",
                "applicability": ["trusted channel"],
                "invalid_when": ["trusted channel"],
                "source_refs": [source_ref],
            },
            {
                **base,
                "statement": "Reject this ungrounded card.",
                "applicability": ["protected operation"],
                "invalid_when": ["none"],
                "source_refs": [],
            },
        ]


def test_incremental_run_preserves_all_existing_card_statuses(tmp_path: Path) -> None:
    url = "https://wiki.example.test/guide/cards"
    try:
        first = KnowledgeIngestion(
            policy=_policy(),
            fetcher=StaticFetcher(),
            llm_backend=MultiStatusBackend(),
            output_dir=tmp_path,
            prompt_id="cards-v1",
            prompt_text="rendered card prompt",
        )
        first.run([url])
        second = KnowledgeIngestion(
            policy=_policy(),
            fetcher=StaticFetcher(),
            llm_backend=MultiStatusBackend(),
            output_dir=tmp_path,
            prompt_id="cards-v1",
            prompt_text="rendered card prompt",
        )
        second.run([url])
        counts = tuple(
            len(_jsonl(tmp_path / "cards" / "{}.jsonl".format(status)))
            for status in ("accepted", "quarantine", "rejected")
        )
    except TypeError:
        counts = ()

    assert counts == (1, 1, 1)


def test_source_snapshot_preserves_raw_bytes_and_hash_on_disk(tmp_path: Path) -> None:
    raw = b"<p>\xff</p>"
    snapshot = SourceSnapshot.create(
        url="https://wiki.example.test/guide/binary",
        parent_url=None,
        depth=0,
        status_code=200,
        headers={"content-type": "text/html"},
        raw_content=raw,
    )
    store = CanonicalStore(tmp_path)
    rows = store.write_sources([snapshot])

    assert getattr(snapshot, "raw_bytes", None) == raw
    assert snapshot.content_hash == hashlib.sha256(raw).hexdigest()
    assert (tmp_path / rows[0]["raw_content_path"]).read_bytes() == raw


def test_crawler_retries_transient_http_statuses_but_not_other_4xx() -> None:
    url = "https://wiki.example.test/guide/retry-status"
    sleeps: list[float] = []

    @dataclass
    class SequenceFetcher:
        statuses: list[int]

        def __post_init__(self) -> None:
            self.calls = 0

        def __call__(self, requested_url: str, *, max_bytes: int, **kwargs: object) -> FetchResponse:
            status = self.statuses[self.calls]
            self.calls += 1
            return FetchResponse(
                url=requested_url,
                status_code=status,
                headers={"content-type": "text/html"},
                body=b"<p>retry</p>",
            )

    transient = SequenceFetcher([503, 200])
    transient_result = WikiCrawler(
        _policy(max_retries=1, retry_delay_seconds=0.2),
        transient,
        sleep=sleeps.append,
    ).crawl([url])

    assert transient.calls == 2
    assert sleeps == [0.2]
    assert transient_result.failures == []
    assert transient_result.snapshots[0].fetch_metadata["attempts"] == 2

    non_transient = SequenceFetcher([404, 200])
    non_transient_result = WikiCrawler(
        _policy(max_retries=1),
        non_transient,
        sleep=lambda _: None,
    ).crawl([url])
    assert non_transient.calls == 1
    assert non_transient_result.failures[0]["error_code"] == "http_error"


def test_none_statement_is_missing_not_the_string_none() -> None:
    snapshot = SourceSnapshot.create(
        url="https://wiki.example.test/guide/none",
        parent_url=None,
        depth=0,
        status_code=200,
        headers={"content-type": "text/html"},
        raw_content=b"<p>source</p>",
    )
    blocks = parse_html_to_blocks(snapshot, "<p>source</p>")

    @dataclass
    class NoneStatementBackend:
        model_id: str = "fake-llm-v1"

        def generate(
            self,
            _snapshot: SourceSnapshot,
            _blocks: list[object],
            *,
            prompt_id: str,
            prompt_text: str = "",
        ) -> list[dict[str, object]]:
            return [
                {
                    "statement": None,
                    "knowledge_type": "validation",
                    "applicability": ["protected operation"],
                    "invalid_when": ["none"],
                    "evidence_required": ["compare input"],
                    "recommended_actions": ["reject before dispatch"],
                    "source_refs": [
                        {
                            "snapshot_hash": snapshot.content_hash,
                            "block_id": blocks[0].block_id,
                        }
                    ],
                    "confidence": 0.8,
                }
            ]

    try:
        candidates = CandidateExtractor(
            NoneStatementBackend(),
            prompt_id="none-v1",
            prompt_text="actual prompt text",
        ).extract(snapshot, blocks)
    except TypeError:
        candidates = []
    assert candidates, "CandidateExtractor must accept prompt_text"
    report = QualityGate().evaluate(candidates, blocks)

    assert report.accepted == []
    assert report.rejected[0].reasons == ["statement"]


def test_prompt_text_is_forwarded_and_hashes_candidate_and_manifest(tmp_path: Path) -> None:
    url = "https://wiki.example.test/guide/prompt"
    prompt_one = "Extract only grounded validation guidance."
    prompt_two = "Extract only grounded validation guidance, including exceptions."

    @dataclass
    class CapturingBackend:
        model_id: str = "fake-llm-v1"

        def __post_init__(self) -> None:
            self.seen_prompts: list[tuple[str, str]] = []

        def generate(
            self,
            snapshot: SourceSnapshot,
            blocks: list[object],
            *,
            prompt_id: str,
            prompt_text: str = "",
        ) -> list[dict[str, object]]:
            self.seen_prompts.append((prompt_id, prompt_text))
            return [
                {
                    "statement": "Compare a token before dispatch.",
                    "knowledge_type": "validation",
                    "applicability": ["protected operation"],
                    "invalid_when": ["none"],
                    "evidence_required": ["compare input"],
                    "recommended_actions": ["reject before dispatch"],
                    "source_refs": [
                        {
                            "snapshot_hash": snapshot.content_hash,
                            "block_id": blocks[0].block_id,
                        }
                    ],
                    "confidence": 0.8,
                }
            ]

    snapshot = SourceSnapshot.create(
        url=url,
        parent_url=None,
        depth=0,
        status_code=200,
        headers={"content-type": "text/html"},
        raw_content=b"<p>prompt</p>",
    )
    blocks = parse_html_to_blocks(snapshot, "<p>prompt</p>")
    backend = CapturingBackend()
    try:
        candidates = CandidateExtractor(
            backend,
            prompt_id="same-id",
            prompt_text=prompt_one,
        ).extract(snapshot, blocks)
    except TypeError:
        candidates = []

    assert backend.seen_prompts == [("same-id", prompt_one)]
    assert candidates[0].prompt_hash == hashlib.sha256(prompt_one.encode("utf-8")).hexdigest()

    try:
        KnowledgeIngestion(
            policy=_policy(),
            fetcher=StaticFetcher(),
            llm_backend=CapturingBackend(),
            output_dir=tmp_path / "one",
            prompt_id="same-id",
            prompt_text=prompt_one,
        ).run([url])
        KnowledgeIngestion(
            policy=_policy(),
            fetcher=StaticFetcher(),
            llm_backend=CapturingBackend(),
            output_dir=tmp_path / "two",
            prompt_id="same-id",
            prompt_text=prompt_two,
        ).run([url])
        first_manifest = json.loads((tmp_path / "one" / "manifest.json").read_text(encoding="utf-8"))
        second_manifest = json.loads((tmp_path / "two" / "manifest.json").read_text(encoding="utf-8"))
        manifest_hashes = (first_manifest["prompt_hash"], second_manifest["prompt_hash"])
    except TypeError:
        manifest_hashes = ()

    assert manifest_hashes == (
        hashlib.sha256(prompt_one.encode("utf-8")).hexdigest(),
        hashlib.sha256(prompt_two.encode("utf-8")).hexdigest(),
    )
    assert manifest_hashes[0] != manifest_hashes[1]


def test_unchanged_root_still_discovers_and_crawls_changed_child() -> None:
    root = "https://wiki.example.test/guide/root"
    child = "https://wiki.example.test/guide/child"
    root_body = b'<a href="/guide/child">child</a>'

    @dataclass
    class MappingFetcher:
        pages: dict[str, bytes]

        def __post_init__(self) -> None:
            self.calls: list[str] = []

        def __call__(self, url: str, *, max_bytes: int, **kwargs: object) -> FetchResponse:
            self.calls.append(url)
            return FetchResponse(
                url=url,
                status_code=200,
                headers={"content-type": "text/html"},
                body=self.pages[url],
            )

    fetcher = MappingFetcher(
        {
            root: root_body,
            child: b"<p>changed child content</p>",
        }
    )
    result = WikiCrawler(
        _policy(max_depth=1),
        fetcher,
        known_content_hashes={hashlib.sha256(root_body).hexdigest()},
    ).crawl([root])

    assert fetcher.calls == [root, child]
    assert [snapshot.url for snapshot in result.snapshots] == [child]
    assert result.skipped_unchanged == [
        {"url": root, "content_hash": hashlib.sha256(root_body).hexdigest()}
    ]


def test_crawler_retries_429_then_persists_successful_page() -> None:
    url = "https://wiki.example.test/guide/rate-limited"
    sleeps: list[float] = []

    @dataclass
    class RateLimitedFetcher:
        def __post_init__(self) -> None:
            self.calls = 0

        def __call__(self, requested_url: str, *, max_bytes: int, **kwargs: object) -> FetchResponse:
            self.calls += 1
            return FetchResponse(
                url=requested_url,
                status_code=429 if self.calls == 1 else 200,
                headers={"content-type": "text/html"},
                body=b"<p>available after retry</p>",
            )

    fetcher = RateLimitedFetcher()
    result = WikiCrawler(
        _policy(max_retries=1, retry_delay_seconds=0.1),
        fetcher,
        sleep=sleeps.append,
    ).crawl([url])

    assert fetcher.calls == 2
    assert sleeps == [0.1]
    assert result.failures == []
    assert [snapshot.url for snapshot in result.snapshots] == [url]


def test_incremental_history_a_to_b_to_a_republishes_a_as_current(tmp_path: Path) -> None:
    url = "https://wiki.example.test/guide/versioned"
    body_a = b"<p>version A</p>"
    body_b = b"<p>version B</p>"

    @dataclass
    class VersionedFetcher:
        body: bytes

        def __call__(self, requested_url: str, *, max_bytes: int, **kwargs: object) -> FetchResponse:
            return FetchResponse(
                url=requested_url,
                status_code=200,
                headers={"content-type": "text/html"},
                body=self.body,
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
                    "statement": "Apply the current guidance.",
                    "knowledge_type": "validation",
                    "applicability": ["protected operation"],
                    "invalid_when": ["none"],
                    "evidence_required": ["source evidence"],
                    "recommended_actions": ["reject invalid input"],
                    "source_refs": [
                        {
                            "snapshot_hash": snapshot.content_hash,
                            "block_id": blocks[0].block_id,
                        }
                    ],
                    "confidence": 0.8,
                }
            ]

    def ingest(body: bytes):
        return KnowledgeIngestion(
            policy=_policy(),
            fetcher=VersionedFetcher(body),
            llm_backend=OneCardBackend(),
            output_dir=tmp_path,
            prompt_id="versioned-v1",
            prompt_text="extract current guidance",
        ).run([url])

    first = ingest(body_a)
    second = ingest(body_b)
    third = ingest(body_a)

    hash_a = hashlib.sha256(body_a).hexdigest()
    hash_b = hashlib.sha256(body_b).hexdigest()
    manifest = json.loads((tmp_path / "manifest.json").read_text(encoding="utf-8"))
    accepted = _jsonl(tmp_path / "cards" / "accepted.jsonl")

    assert first.crawl_result.snapshots[0].content_hash == hash_a
    assert second.crawl_result.snapshots[0].content_hash == hash_b
    assert [snapshot.content_hash for snapshot in third.crawl_result.snapshots] == [hash_a]
    assert manifest["page_hashes"] == {url: hash_a}
    assert {card["source_refs"][0]["snapshot_hash"] for card in accepted} == {
        hash_a,
        hash_b,
    }


def test_none_knowledge_type_is_rejected_as_missing_schema_field() -> None:
    snapshot = SourceSnapshot.create(
        url="https://wiki.example.test/guide/type",
        parent_url=None,
        depth=0,
        status_code=200,
        headers={"content-type": "text/html"},
        raw_content=b"<p>source</p>",
    )
    blocks = parse_html_to_blocks(snapshot, "<p>source</p>")

    @dataclass
    class NoneTypeBackend:
        model_id: str = "fake-llm-v1"

        def generate(
            self,
            _snapshot: SourceSnapshot,
            _blocks: list[object],
            *,
            prompt_id: str,
            prompt_text: str,
        ) -> list[dict[str, object]]:
            return [
                {
                    "statement": "Compare input before dispatch.",
                    "knowledge_type": None,
                    "applicability": ["protected operation"],
                    "invalid_when": ["none"],
                    "evidence_required": ["source evidence"],
                    "recommended_actions": ["reject invalid input"],
                    "source_refs": [
                        {
                            "snapshot_hash": snapshot.content_hash,
                            "block_id": blocks[0].block_id,
                        }
                    ],
                    "confidence": 0.8,
                }
            ]

    candidates = CandidateExtractor(
        NoneTypeBackend(),
        prompt_id="none-type-v1",
        prompt_text="extract schema-conformant cards",
    ).extract(snapshot, blocks)
    report = QualityGate().evaluate(candidates, blocks)

    assert report.accepted == []
    assert report.rejected[0].reasons == ["knowledge_type"]
