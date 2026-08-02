"""Filesystem-backed canonical store with JSONL cards and source provenance."""

from __future__ import annotations

import json
from hashlib import sha256
from pathlib import Path
from typing import Any, Dict, Iterable, List

from .contracts import (
    CanonicalKnowledgeCard,
    QualityReport,
    SourceSnapshot,
    jsonable,
)


class CanonicalStore:
    """Persist and reread a versioned ingestion snapshot without external services."""

    def __init__(self, root: Path) -> None:
        self.root = Path(root)
        self.sources_dir = self.root / "sources"
        self.cards_dir = self.root / "cards"
        self.manifest_path = self.root / "manifest.json"

    @staticmethod
    def _write_jsonl(path: Path, rows: Iterable[Dict[str, Any]]) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        text = "".join(
            json.dumps(
                jsonable(row),
                ensure_ascii=False,
                sort_keys=True,
                allow_nan=False,
            )
            + "\n"
            for row in rows
        )
        path.write_text(text, encoding="utf-8")

    @staticmethod
    def _read_jsonl(path: Path) -> List[Dict[str, Any]]:
        if not path.exists():
            return []
        return [
            json.loads(line)
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]

    @staticmethod
    def _row_key(row: Dict[str, Any]) -> str:
        return json.dumps(
            jsonable(row),
            ensure_ascii=False,
            sort_keys=True,
            allow_nan=False,
        )

    def write_sources(self, snapshots: Iterable[SourceSnapshot]) -> List[Dict[str, Any]]:
        snapshots = list(snapshots)
        for snapshot in snapshots:
            actual_hash = sha256(snapshot.raw_bytes).hexdigest()
            if actual_hash != snapshot.content_hash:
                raise ValueError("snapshot content_hash does not match raw_bytes")
        self.sources_dir.mkdir(parents=True, exist_ok=True)
        raw_dir = self.sources_dir / "raw"
        raw_dir.mkdir(parents=True, exist_ok=True)
        snapshots_path = self.sources_dir / "snapshots.jsonl"
        rows = self._read_jsonl(snapshots_path)
        indexes = {
            (str(row["url"]), str(row["content_hash"])): index
            for index, row in enumerate(rows)
        }
        for snapshot in snapshots:
            relative_raw_path = Path("sources") / "raw" / "{}.html".format(snapshot.content_hash)
            (self.root / relative_raw_path).write_bytes(snapshot.raw_bytes)
            row = snapshot.to_dict(raw_content_path=relative_raw_path.as_posix())
            identity = (snapshot.url, snapshot.content_hash)
            if identity in indexes:
                rows[indexes[identity]] = row
            else:
                indexes[identity] = len(rows)
                rows.append(row)
        self._write_jsonl(snapshots_path, rows)
        return rows

    def write_quality_report(self, report: QualityReport) -> None:
        self._merge_jsonl(
            self.cards_dir / "accepted.jsonl",
            (jsonable(card) for card in report.accepted),
        )
        self._merge_jsonl(
            self.cards_dir / "quarantine.jsonl",
            (jsonable(record) for record in report.quarantine),
        )
        self._merge_jsonl(
            self.cards_dir / "rejected.jsonl",
            (jsonable(record) for record in report.rejected),
        )

    def _merge_jsonl(self, path: Path, incoming: Iterable[Dict[str, Any]]) -> None:
        rows = self._read_jsonl(path)
        seen = {self._row_key(row) for row in rows}
        for row in incoming:
            key = self._row_key(row)
            if key not in seen:
                seen.add(key)
                rows.append(row)
        self._write_jsonl(path, rows)

    def artifact_hashes(self) -> Dict[str, str]:
        paths = [
            self.sources_dir / "snapshots.jsonl",
            self.cards_dir / "accepted.jsonl",
            self.cards_dir / "quarantine.jsonl",
            self.cards_dir / "rejected.jsonl",
        ]
        return {
            path.relative_to(self.root).as_posix(): sha256(path.read_bytes()).hexdigest()
            for path in paths
        }

    def write_manifest(self, manifest: Dict[str, Any]) -> Path:
        self.root.mkdir(parents=True, exist_ok=True)
        self.manifest_path.write_text(
            json.dumps(
                jsonable(manifest),
                ensure_ascii=False,
                indent=2,
                sort_keys=True,
                allow_nan=False,
            )
            + "\n",
            encoding="utf-8",
        )
        return self.manifest_path

    def read_cards(self, status: str) -> List[CanonicalKnowledgeCard]:
        if status != "accepted":
            raise ValueError("only accepted canonical cards are readable")
        path = self.cards_dir / "accepted.jsonl"
        if not path.exists():
            return []
        return [
            CanonicalKnowledgeCard.from_dict(json.loads(line))
            for line in path.read_text(encoding="utf-8").splitlines()
            if line.strip()
        ]
