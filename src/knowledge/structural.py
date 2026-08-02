"""Deterministic HTML-to-structural-block parsing without JavaScript execution."""

from __future__ import annotations

from hashlib import sha256
from html.parser import HTMLParser
from typing import Dict, List, Optional, Tuple

from .contracts import SourceSnapshot, SourceSpan, StructuralBlock


class _StructuralParser(HTMLParser):
    _block_tags = {"p": "paragraph", "pre": "code", "code": "code", "table": "table"}

    def __init__(self, snapshot: SourceSnapshot, html: str) -> None:
        super().__init__(convert_charrefs=True)
        self.snapshot = snapshot
        self.html = html
        self._line_offsets = self._make_line_offsets(html)
        self._headings: Dict[int, str] = {}
        self._active_heading: Optional[Dict[str, object]] = None
        self._active_block: Optional[Dict[str, object]] = None
        self.blocks: List[StructuralBlock] = []

    @staticmethod
    def _make_line_offsets(html: str) -> List[int]:
        offsets = [0]
        for index, char in enumerate(html):
            if char == "\n":
                offsets.append(index + 1)
        return offsets

    def _position(self) -> int:
        line, column = self.getpos()
        return self._line_offsets[line - 1] + column

    def _tag_end(self, start: int) -> int:
        end = self.html.find(">", start)
        return len(self.html) if end < 0 else end + 1

    def _heading_path(self) -> Tuple[str, ...]:
        return tuple(self._headings[level] for level in sorted(self._headings))

    def handle_starttag(self, tag: str, attrs: List[Tuple[str, Optional[str]]]) -> None:
        lowered = tag.lower()
        start = self._position()
        if lowered in {"h1", "h2", "h3", "h4", "h5", "h6"}:
            self._active_heading = {
                "tag": lowered,
                "level": int(lowered[1]),
                "parts": [],
            }
            return
        if self._active_block is not None:
            return
        block_type = self._block_tags.get(lowered)
        if block_type is None:
            return
        self._active_block = {
            "tag": lowered,
            "block_type": block_type,
            "heading_path": self._heading_path(),
            "parts": [],
            "start": start,
            "content_start": self._tag_end(start),
        }

    def handle_endtag(self, tag: str) -> None:
        lowered = tag.lower()
        if self._active_heading is not None and self._active_heading["tag"] == lowered:
            level = int(self._active_heading["level"])
            title = " ".join("".join(self._active_heading["parts"]).split())
            self._headings = {
                existing_level: value
                for existing_level, value in self._headings.items()
                if existing_level < level
            }
            if title:
                self._headings[level] = title
            self._active_heading = None
            return
        if self._active_block is None or self._active_block["tag"] != lowered:
            return
        start = int(self._active_block["content_start"])
        end = self._position()
        text = self.html[start:end]
        if text:
            block_type = str(self._active_block["block_type"])
            heading_path = tuple(self._active_block["heading_path"])
            identity = "{}\0{}\0{}\0{}\0{}".format(
                self.snapshot.content_hash,
                block_type,
                "\0".join(heading_path),
                start,
                end,
            )
            self.blocks.append(
                StructuralBlock(
                    block_id=sha256(identity.encode("utf-8")).hexdigest()[:24],
                    snapshot_hash=self.snapshot.content_hash,
                    block_type=block_type,
                    heading_path=heading_path,
                    text=text,
                    source_span=SourceSpan(start=start, end=end),
                )
            )
        self._active_block = None

    def handle_data(self, data: str) -> None:
        if self._active_heading is not None:
            self._active_heading["parts"].append(data)
        if self._active_block is not None:
            self._active_block["parts"].append(data)


def parse_html_to_blocks(snapshot: SourceSnapshot, html: str) -> List[StructuralBlock]:
    """Extract paragraphs, code and tables while retaining source locations."""
    parser = _StructuralParser(snapshot, html)
    parser.feed(html)
    parser.close()
    return parser.blocks
