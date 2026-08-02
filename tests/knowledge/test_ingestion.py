"""End-to-end persistence contract for offline knowledge ingestion."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path

from knowledge.contracts import CrawlPolicy, FetchResponse, SourceSnapshot, jsonable
from knowledge.ingestion import KnowledgeIngestion
from knowledge.store import CanonicalStore


@dataclass
class FakeFetcher:
    body: str

    def __call__(self, url: str, *, max_bytes: int) -> FetchResponse:
        return FetchResponse(
            url=url,
            status_code=200,
            headers={"content-type": "text/html"},
            body=self.body.encode("utf-8"),
        )


@dataclass
class FakeLLMBackend:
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
                "statement": "Reject an interface-token mismatch before dispatch.",
                "knowledge_type": "validation",
                "applicability": ["a request supplies an interface token"],
                "invalid_when": ["an authenticated channel already validates the caller"],
                "evidence_required": ["the token is compared before dispatch"],
                "recommended_actions": ["return an error before entering the dispatch switch"],
                "source_refs": [
                    {
                        "snapshot_hash": snapshot.content_hash,
                        "block_id": blocks[0].block_id,
                    }
                ],
                "confidence": 0.85,
            },
            {
                "statement": "This candidate lacks provenance and must not publish.",
                "knowledge_type": "validation",
                "applicability": ["always"],
                "invalid_when": [],
                "evidence_required": ["a check"],
                "recommended_actions": ["do something"],
                "source_refs": [],
                "confidence": 0.1,
            },
        ]


def _jsonl(path: Path) -> list[dict[str, object]]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def test_source_snapshot_contract_is_json_serializable() -> None:
    snapshot = SourceSnapshot.create(
        url="https://wiki.example.test/guide/token",
        parent_url=None,
        depth=0,
        status_code=200,
        headers={"content-type": "text/html"},
        raw_content=b"<p>source</p>",
    )

    serialized = json.dumps(jsonable(snapshot))

    assert snapshot.content_hash in serialized


def test_ingestion_persists_snapshots_cards_and_reproducible_manifest(tmp_path: Path) -> None:
    url = "https://wiki.example.test/guide/token"
    policy = CrawlPolicy(
        allowed_host="wiki.example.test",
        allowed_path_prefixes=("/guide/",),
        max_pages=4,
        max_response_bytes=4096,
    )
    ingestion = KnowledgeIngestion(
        policy=policy,
        fetcher=FakeFetcher("<h1>Token</h1><p>Reject mismatches before dispatch.</p>"),
        llm_backend=FakeLLMBackend(),
        output_dir=tmp_path,
        prompt_id="token-guidance-v1",
        prompt_text="Reject mismatches before dispatch.",
    )

    result = ingestion.run([url])

    source_rows = _jsonl(tmp_path / "sources" / "snapshots.jsonl")
    assert len(source_rows) == 1
    assert source_rows[0]["schema_version"] == "1.0"
    raw_path = tmp_path / source_rows[0]["raw_content_path"]
    assert raw_path.read_text(encoding="utf-8") == "<h1>Token</h1><p>Reject mismatches before dispatch.</p>"

    accepted = _jsonl(tmp_path / "cards" / "accepted.jsonl")
    rejected = _jsonl(tmp_path / "cards" / "rejected.jsonl")
    quarantine = _jsonl(tmp_path / "cards" / "quarantine.jsonl")
    assert len(accepted) == 1
    assert accepted[0]["schema_version"] == "1.0"
    assert accepted[0]["source_refs"][0]["snapshot_hash"] == source_rows[0]["content_hash"]
    assert len(rejected) == 1
    assert quarantine == []

    manifest = json.loads((tmp_path / "manifest.json").read_text(encoding="utf-8"))
    assert manifest["schema_version"] == "1.0"
    assert manifest["input_urls"] == [url]
    assert manifest["page_hashes"] == {url: source_rows[0]["content_hash"]}
    assert manifest["model_id"] == "fake-llm-v1"
    assert manifest["prompt_id"] == "token-guidance-v1"
    assert manifest["statistics"] == {
        "pages_fetched": 1,
        "pages_failed": 0,
        "pages_skipped_unchanged": 0,
        "accepted": 1,
        "quarantine": 0,
        "rejected": 1,
    }
    assert set(manifest["artifact_hashes"]) == {
        "sources/snapshots.jsonl",
        "cards/accepted.jsonl",
        "cards/quarantine.jsonl",
        "cards/rejected.jsonl",
    }

    store = CanonicalStore(tmp_path)
    reread = store.read_cards("accepted")
    assert len(reread) == 1
    assert reread[0].statement == accepted[0]["statement"]
    assert result.manifest_path == tmp_path / "manifest.json"
