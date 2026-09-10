"""Dataset loaders for the Apache path-normalization experiment."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any

import yaml

from experiment.apache_path_norm.schema import LEAK_MARKERS, VERSIONS, sha256_text

DEFAULT_DATASET_RELPATH = Path("tests/fixtures/legacy/eval/apache_httpd_path_normalization")


class DatasetError(ValueError):
    """Raised when experiment dataset files are missing or corrupt."""


def _read_json(path: Path) -> Any:
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except FileNotFoundError as exc:
        raise DatasetError(f"Missing required file: {path}") from exc
    except json.JSONDecodeError as exc:
        raise DatasetError(f"Corrupt JSON in {path}: {exc}") from exc


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    if not path.exists():
        raise DatasetError(f"Missing required file: {path}")
    rows: list[dict[str, Any]] = []
    for lineno, line in enumerate(path.read_text(encoding="utf-8").splitlines(), start=1):
        line = line.strip()
        if not line:
            continue
        try:
            item = json.loads(line)
        except json.JSONDecodeError as exc:
            raise DatasetError(f"Corrupt JSONL in {path}:{lineno}: {exc}") from exc
        if not isinstance(item, dict):
            raise DatasetError(f"JSONL row must be object at {path}:{lineno}")
        rows.append(item)
    return rows


def find_leak_markers(text: str) -> list[str]:
    hits: list[str] = []
    for marker in LEAK_MARKERS:
        if marker.lower() in text.lower():
            hits.append(marker)
    return hits


def parse_raw_fragments(text: str) -> list[dict[str, Any]]:
    chunks = re.split(r"(?m)^## Fragment\s+", text)
    fragments: list[dict[str, Any]] = []
    for chunk in chunks[1:]:
        header, _, body = chunk.partition("\n")
        knowledge_id = ""
        meta: dict[str, Any] = {
            "applicable_versions": [],
            "preconditions": [],
            "invalid_when": [],
            "source_label": "",
            "commit": "",
            "content_hash_seed": "",
        }
        text_lines: list[str] = []
        in_text = False
        list_key: str | None = None
        for raw_line in body.splitlines():
            line = raw_line.rstrip()
            if line.startswith("knowledge_id:"):
                knowledge_id = line.split(":", 1)[1].strip()
                list_key = None
                continue
            if line.startswith("source_label:"):
                meta["source_label"] = line.split(":", 1)[1].strip()
                list_key = None
                continue
            if line.startswith("commit:"):
                meta["commit"] = line.split(":", 1)[1].strip()
                list_key = None
                continue
            if line.startswith("content_hash_seed:"):
                meta["content_hash_seed"] = line.split(":", 1)[1].strip()
                list_key = None
                continue
            if line.startswith("applicable_versions:"):
                list_key = "applicable_versions"
                continue
            if line.startswith("preconditions:"):
                list_key = "preconditions"
                continue
            if line.startswith("invalid_when:"):
                list_key = "invalid_when"
                continue
            if line.startswith("text:"):
                in_text = True
                list_key = None
                continue
            if list_key and line.strip().startswith("- "):
                meta[list_key].append(line.strip()[2:].strip())
                continue
            if in_text:
                if line.startswith("  "):
                    text_lines.append(line[2:])
                elif line.strip() == "":
                    text_lines.append("")
                else:
                    in_text = False
        fragments.append(
            {
                "knowledge_id": knowledge_id or f"raw-{header.strip().split()[0].lower()}",
                "title": header.strip(),
                "text": "\n".join(text_lines).strip(),
                **meta,
            }
        )
    return fragments


def extract_code_facts(snapshot_text: str) -> list[str]:
    facts: list[str] = []
    for line in snapshot_text.splitlines():
        line = line.strip()
        if line.startswith("- CODE_FACT:"):
            facts.append(line.split(":", 1)[1].strip())
    return facts


class ApacheExperimentDataset:
    def __init__(self, dataset_root: str | Path) -> None:
        self.root = Path(dataset_root)
        if not self.root.exists():
            raise DatasetError(f"Dataset path does not exist: {self.root}")
        self.manifest = _read_json(self.root / "manifest.json")
        self.cases = _read_jsonl(self.root / "cases.jsonl")
        self.ground_truth = _read_jsonl(self.root / "ground_truth.jsonl")
        raw_path = self.root / "knowledge" / "raw" / "fragments.md"
        if not raw_path.exists():
            raise DatasetError(f"Missing required file: {raw_path}")
        self.raw_fragments = parse_raw_fragments(raw_path.read_text(encoding="utf-8"))
        rules_path = self.root / "knowledge" / "structured" / "rules.yaml"
        if not rules_path.exists():
            raise DatasetError(f"Missing required file: {rules_path}")
        loaded_rules = yaml.safe_load(rules_path.read_text(encoding="utf-8")) or []
        if not isinstance(loaded_rules, list):
            raise DatasetError(f"rules.yaml must be a list: {rules_path}")
        self.rules = [r for r in loaded_rules if isinstance(r, dict)]
        self.case_cards = _read_jsonl(
            self.root / "knowledge" / "structured" / "case_cards.jsonl"
        )
        self.decision_points = _read_jsonl(
            self.root / "knowledge" / "structured" / "decision_points.jsonl"
        )
        self.provenance = _read_json(
            self.root / "knowledge" / "structured" / "provenance.json"
        )
        self._validate()

    def _validate(self) -> None:
        case_ids = {c.get("task_id") for c in self.cases}
        gt_ids = {g.get("task_id") for g in self.ground_truth}
        if case_ids != gt_ids:
            raise DatasetError("cases.jsonl and ground_truth.jsonl task_id sets differ")
        for case in self.cases:
            version = case.get("target_version")
            if version not in VERSIONS:
                raise DatasetError(f"Unknown version in case: {version}")
            snap = self.root / str(case.get("code_snapshot_relpath", ""))
            if not snap.exists():
                raise DatasetError(f"Missing code snapshot: {snap}")
            leaks = find_leak_markers(snap.read_text(encoding="utf-8"))
            leaks += find_leak_markers(str(case.get("task_prompt", "")))
            leaks += find_leak_markers(str(case.get("observation_seed", "")))
            if leaks:
                raise DatasetError(
                    f"Agent-visible case/snapshot leak markers {leaks} in {case.get('task_id')}"
                )
        for frag in self.raw_fragments:
            leaks = find_leak_markers(json.dumps(frag, ensure_ascii=False))
            if leaks:
                raise DatasetError(f"Raw knowledge leak markers {leaks}: {frag.get('knowledge_id')}")
        for item in self.rules + self.case_cards + self.decision_points:
            leaks = find_leak_markers(json.dumps(item, ensure_ascii=False))
            if leaks:
                raise DatasetError(f"Structured knowledge leak markers {leaks}")

    def case_by_version(self, version: str) -> dict[str, Any]:
        for case in self.cases:
            if case.get("target_version") == version:
                return case
        raise DatasetError(f"No case for version {version}")

    def ground_truth_by_version(self, version: str) -> dict[str, Any]:
        for row in self.ground_truth:
            if row.get("target_version") == version:
                return row
        raise DatasetError(f"No ground truth for version {version}")

    def load_snapshot(self, case: dict[str, Any]) -> tuple[str, list[str], str]:
        path = self.root / str(case["code_snapshot_relpath"])
        text = path.read_text(encoding="utf-8")
        return text, extract_code_facts(text), sha256_text(text)

    def knowledge_snapshot_payload(self) -> dict[str, Any]:
        return {
            "raw_fragments": self.raw_fragments,
            "rules": self.rules,
            "case_cards": self.case_cards,
            "decision_points": self.decision_points,
        }


def resolve_dataset_root(project_root: Path, dataset_root: str | Path | None = None) -> Path:
    if dataset_root is None:
        return project_root / DEFAULT_DATASET_RELPATH
    path = Path(dataset_root)
    if not path.is_absolute():
        path = project_root / path
    return path
