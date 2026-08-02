"""Offline contract tests for the controlled public-Wiki crawler."""

from __future__ import annotations

from dataclasses import dataclass

from knowledge.contracts import CrawlPolicy, FetchResponse
from knowledge.crawler import WikiCrawler, canonicalize_url


@dataclass
class FakeFetcher:
    pages: dict[str, str]
    failing_urls: set[str]

    def __post_init__(self) -> None:
        self.calls: list[str] = []

    def __call__(self, url: str, *, max_bytes: int) -> FetchResponse:
        self.calls.append(url)
        if url in self.failing_urls:
            raise OSError("offline fixture failure")
        return FetchResponse(
            url=url,
            status_code=200,
            headers={"content-type": "text/html"},
            body=self.pages[url].encode("utf-8"),
        )


def test_canonicalize_url_rejects_non_http_and_normalizes_query_and_fragment() -> None:
    assert canonicalize_url("https://wiki.example.test/guide/a?z=2&a=1#heading") == (
        "https://wiki.example.test/guide/a?a=1&z=2"
    )
    assert canonicalize_url("https://wiki.example.test/guide/../private") == (
        "https://wiki.example.test/private"
    )
    assert canonicalize_url("HTTP://WIKI.EXAMPLE.TEST:80/guide/a") == (
        "http://wiki.example.test/guide/a"
    )
    assert canonicalize_url("file:///etc/passwd") is None
    assert canonicalize_url("javascript:alert(1)") is None


def test_crawler_enforces_origin_path_depth_and_limits_and_records_failure() -> None:
    root = "https://wiki.example.test/guide/start?a=1&b=2"
    next_page = "https://wiki.example.test/guide/next?a=1&z=9"
    failing_page = "https://wiki.example.test/guide/failing"
    fetcher = FakeFetcher(
        pages={
            root: """
                <a href="/guide/next?z=9&a=1#section">next</a>
                <a href="/guide/failing">failure</a>
                <a href="/private/secret">blocked path</a>
                <a href="https://elsewhere.example.test/guide/x">other host</a>
                <a href="javascript:alert(1)">no script execution</a>
            """,
            next_page: '<a href="/guide/deeper">beyond depth</a>',
        },
        failing_urls={failing_page},
    )
    policy = CrawlPolicy(
        allowed_host="wiki.example.test",
        allowed_path_prefixes=("/guide/",),
        max_depth=1,
        max_pages=4,
        max_response_bytes=4096,
    )

    result = WikiCrawler(policy, fetcher).crawl(
        ["https://wiki.example.test/guide/start?b=2&a=1#intro"]
    )

    assert [snapshot.url for snapshot in result.snapshots] == [root, next_page]
    assert fetcher.calls == [root, next_page, failing_page]
    assert result.failures == [
        {
            "schema_version": "1.0",
            "url": failing_page,
            "depth": 1,
            "error_code": "fetch_error",
            "message": "offline fixture failure",
        }
    ]
    assert "https://wiki.example.test/private/secret" in result.blocked_urls
    assert "https://elsewhere.example.test/guide/x" in result.blocked_urls
    assert "https://wiki.example.test/guide/deeper" in result.blocked_urls


def test_crawler_stops_after_configured_page_limit() -> None:
    root = "https://wiki.example.test/guide/start"
    first_child = "https://wiki.example.test/guide/a"
    second_child = "https://wiki.example.test/guide/b"
    fetcher = FakeFetcher(
        pages={
            root: '<a href="/guide/a">a</a><a href="/guide/b">b</a>',
            first_child: "<p>a</p>",
            second_child: "<p>b</p>",
        },
        failing_urls=set(),
    )
    policy = CrawlPolicy(
        allowed_host="wiki.example.test",
        allowed_path_prefixes=("/guide/",),
        max_pages=2,
        max_response_bytes=4096,
    )

    result = WikiCrawler(policy, fetcher).crawl([root])

    assert fetcher.calls == [root, first_child]
    assert [snapshot.url for snapshot in result.snapshots] == [root, first_child]
    assert result.page_limit_reached is True


def test_crawler_skips_unchanged_content_using_injected_hash_inventory() -> None:
    root = "https://wiki.example.test/guide/start"
    fetcher = FakeFetcher(
        pages={root: "<p>same content</p>"},
        failing_urls=set(),
    )
    policy = CrawlPolicy(
        allowed_host="wiki.example.test",
        allowed_path_prefixes=("/guide/",),
        max_pages=1,
        max_response_bytes=4096,
    )
    first = WikiCrawler(policy, fetcher).crawl([root])

    repeat_fetcher = FakeFetcher(pages={root: "<p>same content</p>"}, failing_urls=set())
    second = WikiCrawler(
        policy,
        repeat_fetcher,
        known_content_hashes={first.snapshots[0].content_hash},
    ).crawl([root])

    assert second.snapshots == []
    assert second.skipped_unchanged == [
        {
            "url": root,
            "content_hash": first.snapshots[0].content_hash,
        }
    ]
    assert repeat_fetcher.calls == [root]
