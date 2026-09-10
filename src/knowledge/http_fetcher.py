"""Bounded urllib fetcher for the controlled document crawler."""

from __future__ import annotations

from urllib.error import HTTPError
from urllib.request import Request, urlopen

from .document_contracts import FetchResponse


class BoundedHttpFetcher:
    def __init__(self, *, user_agent: str = "dig-document-crawler/1.0") -> None:
        self.user_agent = user_agent

    def __call__(
        self,
        url: str,
        *,
        max_bytes: int,
        timeout_seconds: float = 10.0,
    ) -> FetchResponse:
        request = Request(
            url,
            headers={"User-Agent": self.user_agent, "Accept": "text/html,text/markdown,text/plain"},
            method="GET",
        )
        try:
            response = urlopen(request, timeout=timeout_seconds)
        except HTTPError as error:
            response = error
        with response:
            body = response.read(max_bytes + 1)
            if len(body) > max_bytes:
                raise ValueError("HTTP response exceeds the configured byte limit")
            headers = {str(key): str(value) for key, value in response.headers.items()}
            return FetchResponse(
                url=str(response.geturl()),
                status_code=int(response.status),
                headers=headers,
                body=body,
            )

