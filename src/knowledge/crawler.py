"""Controlled, fetcher-injected crawler for static public Wiki content."""

from __future__ import annotations

from html.parser import HTMLParser
import inspect
import posixpath
import time
from typing import Callable, Iterable, List, Mapping, Optional, Set, Tuple
from urllib.parse import parse_qsl, quote, unquote, urlencode, urljoin, urlsplit, urlunsplit

from .document_contracts import CrawlPolicy, CrawlResult, FetchResponse, SourceSnapshot


Fetcher = Callable[..., FetchResponse]
RobotsChecker = Callable[[str], bool]
Sleep = Callable[[float], None]


def canonicalize_url(url: str) -> Optional[str]:
    """Normalize an HTTP(S) URL without fragments or query ordering variance."""
    try:
        parsed = urlsplit(url)
        scheme = parsed.scheme.lower()
        hostname = parsed.hostname
        port = parsed.port
    except (TypeError, ValueError):
        return None
    if scheme not in ("http", "https") or not hostname:
        return None
    if parsed.username is not None or parsed.password is not None:
        return None
    hostname = hostname.lower()
    if port is not None and not ((scheme == "http" and port == 80) or (scheme == "https" and port == 443)):
        hostname = "{}:{}".format(hostname, port)
    decoded_path = unquote(parsed.path or "/")
    path = posixpath.normpath(decoded_path)
    if not path.startswith("/"):
        path = "/" + path
    if decoded_path.endswith("/") and path != "/" and not path.endswith("/"):
        path += "/"
    path = quote(path, safe="/:@-._~!$&'()*+,;=")
    query = urlencode(sorted(parse_qsl(parsed.query, keep_blank_values=True)), doseq=True)
    return urlunsplit((scheme, hostname, path, query, ""))


class _LinkParser(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.links: List[str] = []

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        if tag.lower() != "a":
            return
        for key, value in attrs:
            if key.lower() == "href" and value:
                self.links.append(value)
                return


class WikiCrawler:
    """Crawl only policy-allowed pages; all content is supplied by ``fetcher``."""

    def __init__(
        self,
        policy: CrawlPolicy,
        fetcher: Fetcher,
        *,
        known_content_hashes: Optional[Iterable[str]] = None,
        known_page_hashes: Optional[Mapping[str, str]] = None,
        robots_checker: Optional[RobotsChecker] = None,
        sleep: Sleep = time.sleep,
    ) -> None:
        self.policy = policy
        self.fetcher = fetcher
        self.known_content_hashes: Set[str] = set(known_content_hashes or ())
        self.known_page_hashes = dict(known_page_hashes or {})
        self._has_known_page_hashes = known_page_hashes is not None
        self.robots_checker = robots_checker
        self.sleep = sleep

    def _is_allowed(self, url: str) -> bool:
        try:
            parsed = urlsplit(url)
            hostname = parsed.hostname
            port = parsed.port
        except (TypeError, ValueError):
            return False
        default_port = 80 if parsed.scheme == "http" else 443
        port_allowed = (
            port is None
            or port == default_port
            or port in self.policy.allow_ports
        )
        return (
            parsed.scheme in self.policy.allowed_schemes
            and hostname is not None
            and hostname.lower() == self.policy.allowed_host.lower()
            and port_allowed
            and any(parsed.path.startswith(prefix) for prefix in self.policy.allowed_path_prefixes)
        )

    def _fetch(self, url: str) -> FetchResponse:
        try:
            parameters = inspect.signature(self.fetcher).parameters.values()
            accepts_timeout = any(
                parameter.name == "timeout_seconds"
                or parameter.kind is inspect.Parameter.VAR_KEYWORD
                for parameter in parameters
            )
        except (TypeError, ValueError):
            accepts_timeout = True
        if accepts_timeout:
            return self.fetcher(
                url,
                max_bytes=self.policy.max_response_bytes,
                timeout_seconds=self.policy.fetch_timeout_seconds,
            )
        return self.fetcher(url, max_bytes=self.policy.max_response_bytes)

    def _robots_allowed(self, url: str) -> Tuple[bool, Optional[str]]:
        if self.policy.robots_policy == "allow_all":
            return True, None
        if self.policy.robots_policy == "deny_all":
            return False, None
        if self.robots_checker is None:
            return False, None
        try:
            return bool(self.robots_checker(url)), None
        except Exception as error:
            return False, str(error)

    @staticmethod
    def _is_retryable_status(status_code: int) -> bool:
        return status_code == 429 or 500 <= status_code <= 599

    @staticmethod
    def _links(html: str) -> List[str]:
        parser = _LinkParser()
        parser.feed(html)
        parser.close()
        return parser.links

    def crawl(self, seed_urls: Iterable[str]) -> CrawlResult:
        result = CrawlResult()
        pending: List[Tuple[str, Optional[str], int]] = []
        seen: Set[str] = set()
        for seed_url in seed_urls:
            canonical = canonicalize_url(seed_url)
            if canonical is None:
                result.failures.append(
                    {
                        "schema_version": "1.0",
                        "url": str(seed_url),
                        "depth": 0,
                        "error_code": "invalid_url",
                        "message": "URL is not a canonical HTTP(S) URL",
                    }
                )
                continue
            if not self._is_allowed(canonical):
                result.blocked_urls.append(str(seed_url))
                continue
            if canonical not in seen:
                seen.add(canonical)
                pending.append((canonical, None, 0))

        attempts = 0
        while pending and attempts < self.policy.max_pages:
            url, parent_url, depth = pending.pop(0)
            attempts += 1
            robots_allowed, robots_error = self._robots_allowed(url)
            if not robots_allowed:
                result.failures.append(
                    {
                        "schema_version": "1.0",
                        "url": url,
                        "depth": depth,
                        "error_code": (
                            "robots_checker_error" if robots_error else "robots_denied"
                        ),
                        "message": robots_error or "robots policy denied URL",
                        "robots_policy": self.policy.robots_policy,
                    }
                )
                continue

            fetch_attempts = 0
            retry_delays: List[float] = []
            response: Optional[FetchResponse] = None
            error: Optional[Exception] = None
            while fetch_attempts <= self.policy.max_retries:
                fetch_attempts += 1
                try:
                    response = self._fetch(url)
                    error = None
                    if (
                        self._is_retryable_status(response.status_code)
                        and fetch_attempts <= self.policy.max_retries
                    ):
                        retry_delays.append(self.policy.retry_delay_seconds)
                        self.sleep(self.policy.retry_delay_seconds)
                        response = None
                        continue
                    break
                except Exception as caught_error:
                    error = caught_error
                    if isinstance(caught_error, TypeError):
                        break
                    if fetch_attempts > self.policy.max_retries:
                        break
                    retry_delays.append(self.policy.retry_delay_seconds)
                    self.sleep(self.policy.retry_delay_seconds)

            if response is None:
                failure = {
                    "schema_version": "1.0",
                    "url": url,
                    "depth": depth,
                    "error_code": "fetch_error",
                    "message": str(error),
                }
                if fetch_attempts > 1:
                    failure.update(
                        {
                            "attempts": fetch_attempts,
                            "retry_delays": retry_delays,
                            "timeout_seconds": self.policy.fetch_timeout_seconds,
                        }
                    )
                result.failures.append(failure)
                continue

            effective_url = canonicalize_url(response.url)
            if effective_url is None:
                result.failures.append(
                    {
                        "schema_version": "1.0",
                        "url": url,
                        "depth": depth,
                        "error_code": "invalid_response_url",
                        "message": "fetcher returned an invalid effective URL",
                        "response_url": response.url,
                    }
                )
                continue
            if not self._is_allowed(effective_url):
                result.failures.append(
                    {
                        "schema_version": "1.0",
                        "url": url,
                        "depth": depth,
                        "error_code": "response_url_disallowed",
                        "message": "fetcher returned an effective URL outside crawl policy",
                        "response_url": effective_url,
                    }
                )
                continue
            if response.status_code < 200 or response.status_code >= 300:
                failure = {
                    "schema_version": "1.0",
                    "url": url,
                    "depth": depth,
                    "error_code": "http_error",
                    "message": "HTTP {}".format(response.status_code),
                }
                if fetch_attempts > 1:
                    failure.update(
                        {
                            "attempts": fetch_attempts,
                            "retry_delays": retry_delays,
                            "timeout_seconds": self.policy.fetch_timeout_seconds,
                        }
                    )
                result.failures.append(failure)
                continue
            if len(response.body) > self.policy.max_response_bytes:
                result.failures.append(
                    {
                        "schema_version": "1.0",
                        "url": url,
                        "depth": depth,
                        "error_code": "response_too_large",
                        "message": "response exceeds configured byte limit",
                    }
                )
                continue

            snapshot = SourceSnapshot.create(
                url=effective_url,
                parent_url=parent_url,
                depth=depth,
                status_code=response.status_code,
                headers=response.headers,
                raw_content=response.body,
                fetch_metadata={
                    "robots_policy": self.policy.robots_policy,
                    "robots_allowed": True,
                    "timeout_seconds": self.policy.fetch_timeout_seconds,
                    "attempts": fetch_attempts,
                    "retry_delays": retry_delays,
                },
            )
            is_unchanged = (
                self.known_page_hashes.get(effective_url) == snapshot.content_hash
                if self._has_known_page_hashes
                else snapshot.content_hash in self.known_content_hashes
            )
            if is_unchanged:
                result.skipped_unchanged.append(
                    {"url": effective_url, "content_hash": snapshot.content_hash}
                )
            else:
                result.snapshots.append(snapshot)

            html = snapshot.raw_text
            for href in self._links(html):
                raw_child_url = urljoin(effective_url, href)
                try:
                    child_scheme = urlsplit(raw_child_url).scheme.lower()
                except (TypeError, ValueError):
                    child_scheme = ""
                if child_scheme and child_scheme not in self.policy.allowed_schemes:
                    continue
                child_url = canonicalize_url(raw_child_url)
                if child_url is None:
                    result.failures.append(
                        {
                            "schema_version": "1.0",
                            "url": raw_child_url,
                            "depth": depth + 1,
                            "error_code": "invalid_url",
                            "message": "URL is not a canonical HTTP(S) URL",
                        }
                    )
                    continue
                child_depth = depth + 1
                if (
                    not self._is_allowed(child_url)
                    or child_depth > self.policy.max_depth
                ):
                    if child_url not in result.blocked_urls:
                        result.blocked_urls.append(child_url)
                    continue
                if child_url not in seen:
                    seen.add(child_url)
                    pending.append((child_url, url, child_depth))
        result.page_limit_reached = bool(
            pending and attempts >= self.policy.max_pages
        )
        return result
