"""Loader and leakage validator for the UserIAM InterfaceToken baseline."""

from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any


class DatasetValidationError(ValueError):
    """Raised when the dataset is incomplete, inconsistent, or leaks labels."""


@dataclass(frozen=True)
class UserIAMInterfaceTokenDataset:
    """A loaded dataset with explicit visibility boundaries."""

    root: Path
    manifest: dict[str, Any]
    cases: list[dict[str, Any]]
    ground_truth: list[dict[str, Any]]
    provenance: dict[str, Any]

    @property
    def agent_visible_root(self) -> Path:
        return self.root / "agent_visible"

    @property
    def knowledge_visible_root(self) -> Path:
        return self.root / "knowledge_visible"

    @property
    def ground_truth_root(self) -> Path:
        return self.root / "ground_truth_only"

    @property
    def patch_text(self) -> str:
        return (self.ground_truth_root / "upstream_artifacts" / "f599649d.patch").read_text(
            encoding="utf-8"
        )

    @property
    def real_snapshot_ids(self) -> set[str]:
        return {
            row["case_id"]
            for row in self.ground_truth
            if row["sample_origin"] == "upstream_patch_pair"
        }

    def source_for(self, case_id: str) -> str:
        matching = [row for row in self.cases if row["case_id"] == case_id]
        if len(matching) != 1:
            raise DatasetValidationError(f"unknown or duplicate case_id: {case_id}")
        source_path = _resolve_agent_source_path(
            self.agent_visible_root, str(matching[0]["source_path"])
        )
        return source_path.read_text(encoding="utf-8")


_REQUIRED_ROOT_FILES = (
    "manifest.json",
    "agent_visible/cases.jsonl",
    "knowledge_visible/interface_token_validation.md",
    "ground_truth_only/ground_truth.jsonl",
    "ground_truth_only/provenance.json",
    "ground_truth_only/upstream_artifacts/f599649d.patch",
    "ground_truth_only/upstream_artifacts/issue_I4WQO1.json",
    "ground_truth_only/upstream_artifacts/auth_executor_mgr.gni",
    "ground_truth_only/upstream_artifacts/bundle.json",
    "ground_truth_only/upstream_artifacts/communication_ipc_README_zh.md",
    "ground_truth_only/upstream_artifacts/query_callback_stub_before.cpp",
    "ground_truth_only/upstream_artifacts/query_callback_stub_after.cpp",
)

_FORBIDDEN_AGENT_KEYS = {
    "verdict",
    "expected_code_evidence",
    "expected_knowledge_ids",
    "knowledge_applicable_because",
    "invalid_when_evidence",
    "expected_static_facts",
    "sample_origin",
    "variant_category",
    "before_commit",
    "after_commit",
    "cve_id",
}

_CONTROLLER_ONLY_STRING_LIST_FIELDS = (
    "expected_knowledge_ids",
    "knowledge_applicable_because",
    "invalid_when_evidence",
    "expected_static_facts",
)

_NON_EMPTY_CONTROLLER_ONLY_FIELDS = frozenset(
    {
        "expected_knowledge_ids",
        "knowledge_applicable_because",
        "expected_static_facts",
    }
)

_FORBIDDEN_AGENT_MARKERS = (
    "664eec570e797e20ebed78deb5543c2851a05492",
    "f599649d62ae7dfc99863c4a48df7023a00ce0fe",
    "i4wqo1",
    "fix interface secure",
    "synthetic_variant",
)


def _read_json(path: Path) -> dict[str, Any]:
    try:
        result = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError as exc:
        raise DatasetValidationError(f"invalid JSON: {path}") from exc
    if not isinstance(result, dict):
        raise DatasetValidationError(f"JSON object expected: {path}")
    return result


def _read_jsonl(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for line_number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            row = json.loads(line)
        except json.JSONDecodeError as exc:
            raise DatasetValidationError(f"invalid JSONL at {path}:{line_number}") from exc
        if not isinstance(row, dict):
            raise DatasetValidationError(f"JSON object expected at {path}:{line_number}")
        rows.append(row)
    return rows


def _ensure_required_files(root: Path) -> None:
    missing = [relative for relative in _REQUIRED_ROOT_FILES if not (root / relative).is_file()]
    if missing:
        raise DatasetValidationError(f"missing required dataset files: {', '.join(missing)}")


def _resolve_agent_source_path(agent_root: Path, declared_path: str) -> Path:
    """Resolve a declared source file without crossing the visible-data boundary."""

    resolved_root = agent_root.resolve()
    candidate = (agent_root / declared_path).resolve()
    try:
        candidate.relative_to(resolved_root)
    except ValueError as exc:
        raise DatasetValidationError(
            f"agent-visible source path resolves outside agent-visible tree: {declared_path}"
        ) from exc
    if not candidate.is_file():
        raise DatasetValidationError(
            f"agent-visible case source does not exist: {declared_path}"
        )
    return candidate


def _validate_agent_visible(root: Path, cases: list[dict[str, Any]]) -> None:
    for row in cases:
        leaked_keys = sorted(_FORBIDDEN_AGENT_KEYS.intersection(row))
        if leaked_keys:
            raise DatasetValidationError(
                f"agent-visible case contains prohibited label fields: {leaked_keys}"
            )
        _resolve_agent_source_path(
            root / "agent_visible", str(row.get("source_path", ""))
        )

    for path in sorted((root / "agent_visible").rglob("*")):
        if not path.is_file():
            continue
        text = path.read_text(encoding="utf-8").lower()
        leaked = [marker for marker in _FORBIDDEN_AGENT_MARKERS if marker in text]
        if leaked:
            raise DatasetValidationError(
                f"agent-visible artifact leaks ground truth marker(s): {', '.join(leaked)}"
            )


def _require_nonempty_string(
    row: dict[str, Any], field: str, *, context: str
) -> str:
    if field not in row:
        raise DatasetValidationError(f"{context} {field} is required")
    value = row[field]
    if not isinstance(value, str) or not value.strip():
        raise DatasetValidationError(f"{context} {field} must be a non-empty string")
    return value


def _validate_string_list(
    row: dict[str, Any],
    field: str,
    *,
    context: str,
    allow_empty: bool,
) -> list[str]:
    if field not in row:
        raise DatasetValidationError(f"{context} {field} is required")
    value = row[field]
    if not isinstance(value, list):
        raise DatasetValidationError(f"{context} {field} must be a string list")
    if not allow_empty and not value:
        raise DatasetValidationError(f"{context} {field} must be non-empty")
    if any(not isinstance(item, str) or not item.strip() for item in value):
        raise DatasetValidationError(
            f"{context} {field} entries must be non-empty strings"
        )
    return value


def _validate_case_alignment(
    cases: list[dict[str, Any]], ground_truth: list[dict[str, Any]]
) -> None:
    case_ids = [
        _require_nonempty_string(row, "case_id", context="agent-visible case")
        for row in cases
    ]
    truth_ids = [
        _require_nonempty_string(row, "case_id", context="ground-truth case")
        for row in ground_truth
    ]
    if len(case_ids) != len(set(case_ids)):
        raise DatasetValidationError("duplicate agent-visible case_id")
    if len(truth_ids) != len(set(truth_ids)):
        raise DatasetValidationError("duplicate ground-truth case_id")
    if set(case_ids) != set(truth_ids):
        raise DatasetValidationError("agent-visible cases and ground truth do not align")


def _validate_ground_truth(ground_truth: list[dict[str, Any]]) -> None:
    for row in ground_truth:
        case_id = _require_nonempty_string(
            row, "case_id", context="ground-truth case"
        )
        context = f"ground-truth case {case_id}"
        verdict = row.get("verdict")
        if not isinstance(verdict, str) or verdict not in {
            "vulnerable",
            "not_vulnerable",
        }:
            raise DatasetValidationError(
                f"{context} verdict must be vulnerable or not_vulnerable"
            )
        _validate_string_list(
            row,
            "expected_code_evidence",
            context=context,
            allow_empty=False,
        )
        _require_nonempty_string(row, "sample_origin", context=context)
        _require_nonempty_string(row, "variant_category", context=context)

        for field in _CONTROLLER_ONLY_STRING_LIST_FIELDS:
            _validate_string_list(
                row,
                field,
                context=context,
                allow_empty=field not in _NON_EMPTY_CONTROLLER_ONLY_FIELDS,
            )

        if verdict == "not_vulnerable" and not row["invalid_when_evidence"]:
            raise DatasetValidationError(
                "ground-truth invalid_when_evidence must be non-empty for "
                f"not_vulnerable case {case_id}"
            )


def _validate_manifest(
    manifest: dict[str, Any], cases: list[dict[str, Any]], ground_truth: list[dict[str, Any]]
) -> None:
    if manifest.get("dataset_id") != "openharmony_useriam_interface_token":
        raise DatasetValidationError("unexpected dataset_id")
    if manifest.get("vulnerability_class") != "missing_ipc_interface_token_validation":
        raise DatasetValidationError("unexpected vulnerability_class")
    real_count = sum(
        row.get("sample_origin") == "upstream_patch_pair" for row in ground_truth
    )
    synthetic_count = sum(
        row.get("sample_origin") == "synthetic_variant" for row in ground_truth
    )
    if manifest.get("real_sample_count") != real_count:
        raise DatasetValidationError("manifest real_sample_count does not match ground truth")
    if manifest.get("synthetic_variant_count") != synthetic_count:
        raise DatasetValidationError(
            "manifest synthetic_variant_count does not match ground truth"
        )
    if len(cases) != real_count + synthetic_count:
        raise DatasetValidationError("manifest samples do not cover every case")


def _validate_upstream_artifact_hashes(root: Path, provenance: dict[str, Any]) -> None:
    recorded = provenance.get("artifact_sha256")
    if not isinstance(recorded, dict) or not recorded:
        raise DatasetValidationError("provenance artifact_sha256 is required")
    artifact_root = root / "ground_truth_only" / "upstream_artifacts"
    expected_keys = {
        path.relative_to(root / "ground_truth_only").as_posix()
        for path in artifact_root.rglob("*")
        if path.is_file()
    }
    if set(recorded) != expected_keys:
        raise DatasetValidationError("provenance artifact_sha256 does not cover artifacts")
    for relative_path, expected_digest in recorded.items():
        artifact = root / "ground_truth_only" / relative_path
        actual_digest = hashlib.sha256(artifact.read_bytes()).hexdigest()
        if actual_digest != expected_digest:
            raise DatasetValidationError(
                f"upstream artifact SHA-256 mismatch: {relative_path}"
            )


def validate_useriam_interface_token_dataset(root: str | Path) -> None:
    """Validate file layout, sample alignment, and agent/ground-truth isolation."""

    dataset_root = Path(root)
    _ensure_required_files(dataset_root)
    manifest = _read_json(dataset_root / "manifest.json")
    cases = _read_jsonl(dataset_root / "agent_visible" / "cases.jsonl")
    ground_truth = _read_jsonl(dataset_root / "ground_truth_only" / "ground_truth.jsonl")
    provenance = _read_json(dataset_root / "ground_truth_only" / "provenance.json")
    _validate_agent_visible(dataset_root, cases)
    _validate_case_alignment(cases, ground_truth)
    _validate_ground_truth(ground_truth)
    _validate_manifest(manifest, cases, ground_truth)
    _validate_upstream_artifact_hashes(dataset_root, provenance)


def load_useriam_interface_token_dataset(
    root: str | Path,
) -> UserIAMInterfaceTokenDataset:
    """Load a validated UserIAM InterfaceToken patch-pair dataset."""

    dataset_root = Path(root)
    validate_useriam_interface_token_dataset(dataset_root)
    return UserIAMInterfaceTokenDataset(
        root=dataset_root,
        manifest=_read_json(dataset_root / "manifest.json"),
        cases=_read_jsonl(dataset_root / "agent_visible" / "cases.jsonl"),
        ground_truth=_read_jsonl(dataset_root / "ground_truth_only" / "ground_truth.jsonl"),
        provenance=_read_json(dataset_root / "ground_truth_only" / "provenance.json"),
    )


__all__ = [
    "DatasetValidationError",
    "UserIAMInterfaceTokenDataset",
    "load_useriam_interface_token_dataset",
    "validate_useriam_interface_token_dataset",
]
