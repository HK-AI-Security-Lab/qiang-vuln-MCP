"""Small deterministic Okapi BM25 implementation for bounded document indexes."""

from __future__ import annotations

import math
import re
from collections import Counter
from dataclasses import dataclass
from typing import Iterable, Sequence


BM25_ALGORITHM = "okapi_bm25"
BM25_ALGORITHM_VERSION = "1.0"
DEFAULT_K1 = 1.5
DEFAULT_B = 0.75
_TERM_RE = re.compile(
    r"[a-z0-9](?:[a-z0-9_.+#-]*[a-z0-9+#])?|[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]+",
    re.IGNORECASE,
)
_CJK_RE = re.compile(r"^[\u3400-\u4dbf\u4e00-\u9fff\uf900-\ufaff]+$")


def tokenize(value: str) -> tuple[str, ...]:
    """Tokenize Latin identifiers and CJK unigram/bigram terms without dependencies."""

    result: list[str] = []
    for match in _TERM_RE.finditer(str(value).lower()):
        token = match.group(0)
        if not _CJK_RE.match(token):
            result.append(token)
            continue
        characters = tuple(token)
        result.extend(characters)
        result.extend(
            characters[index] + characters[index + 1]
            for index in range(len(characters) - 1)
        )
    return tuple(result)


@dataclass(frozen=True)
class Bm25Score:
    document_index: int
    score: float


class OkapiBm25Index:
    """Immutable in-memory BM25 statistics for one hierarchical section index."""

    def __init__(
        self,
        documents: Iterable[Sequence[str]],
        *,
        k1: float = DEFAULT_K1,
        b: float = DEFAULT_B,
    ) -> None:
        if not isinstance(k1, (int, float)) or isinstance(k1, bool) or k1 <= 0:
            raise ValueError("BM25 k1 must be positive")
        if not isinstance(b, (int, float)) or isinstance(b, bool) or not 0 <= b <= 1:
            raise ValueError("BM25 b must be between zero and one")
        self.k1 = float(k1)
        self.b = float(b)
        self._term_frequencies = tuple(Counter(document) for document in documents)
        self._lengths = tuple(sum(counter.values()) for counter in self._term_frequencies)
        self.document_count = len(self._term_frequencies)
        self.average_document_length = (
            sum(self._lengths) / self.document_count if self.document_count else 0.0
        )
        frequencies: Counter[str] = Counter()
        for counter in self._term_frequencies:
            frequencies.update(counter.keys())
        self._document_frequencies = frequencies

    def inverse_document_frequency(self, term: str) -> float:
        frequency = self._document_frequencies.get(term, 0)
        if not frequency or not self.document_count:
            return 0.0
        return math.log(
            1.0 + (self.document_count - frequency + 0.5) / (frequency + 0.5)
        )

    def scores(self, query: str) -> tuple[Bm25Score, ...]:
        terms = tuple(dict.fromkeys(tokenize(query)))
        if not terms:
            return tuple(Bm25Score(index, 0.0) for index in range(self.document_count))
        average = self.average_document_length or 1.0
        results: list[Bm25Score] = []
        for index, (frequencies, length) in enumerate(
            zip(self._term_frequencies, self._lengths)
        ):
            score = 0.0
            normalization = self.k1 * (1.0 - self.b + self.b * length / average)
            for term in terms:
                term_frequency = frequencies.get(term, 0)
                if not term_frequency:
                    continue
                score += self.inverse_document_frequency(term) * (
                    term_frequency * (self.k1 + 1.0)
                    / (term_frequency + normalization)
                )
            results.append(Bm25Score(index, score))
        return tuple(results)


__all__ = [
    "BM25_ALGORITHM",
    "BM25_ALGORITHM_VERSION",
    "Bm25Score",
    "DEFAULT_B",
    "DEFAULT_K1",
    "OkapiBm25Index",
    "tokenize",
]
