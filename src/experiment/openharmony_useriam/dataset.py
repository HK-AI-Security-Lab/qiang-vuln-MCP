"""Agent-safe UserIAM case loading and controller-only dataset validation."""

from __future__ import annotations

import json
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from experiment.openharmony_rq1.useriam_dataset import (
    validate_useriam_interface_token_dataset,
)
from .visibility import (
    FORBIDDEN_AGENT_FIELD_NAMES,
    FORBIDDEN_AGENT_MARKERS,
    UserIAMVisibilityError,
    validate_useriam_agent_value,
)


FORBIDDEN_AGENT_FIELDS = (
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
    "ground_truth",
    "provenance",
    "issue_id",
)


class VisibleArtifactError(ValueError):
    """Raised if an agent-visible input contains controller-only information."""


@dataclass(frozen=True)
class UserIAMCase:
    case_id: str
    source_path: str
    task: str
    language: str
    subsystem: str

    @property
    def entity_id(self) -> str:
        return "{}:OnRemoteRequest".format(self.case_id)

    def to_agent_task(self, *, source_facts: list[str] | None = None) -> dict[str, Any]:
        """Return only MCP-safe task input; source is read through a capability."""

        task = {
            "task_id": self.case_id,
            "focus": self.task,
            "facts": list(source_facts or ["For a native OpenHarmony IPC stub"]),
            "source_path": self.source_path,
            "entity_id": self.entity_id,
            "language": self.language,
            "subsystem": self.subsystem,
        }
        validate_useriam_agent_value(task)
        return task


def _visible_roots(root: Path) -> tuple[Path, Path]:
    return root / "agent_visible", root / "knowledge_visible"


def validate_agent_visible_artifacts(root: str | Path) -> None:
    """Fail closed when either data bundle leaks labels or provenance markers."""

    dataset_root = Path(root)
    for visible_root in _visible_roots(dataset_root):
        if not visible_root.is_dir():
            raise VisibleArtifactError("missing visible artifact root: {}".format(visible_root))
        for path in sorted(visible_root.rglob("*"), key=lambda item: item.as_posix()):
            if not path.is_file():
                continue
            try:
                if path.suffix == ".jsonl":
                    for row in _read_cases(path):
                        validate_useriam_agent_value(row)
                else:
                    validate_useriam_agent_value(path.read_text(encoding="utf-8"))
            except UserIAMVisibilityError as exc:
                raise VisibleArtifactError(
                    "agent-visible artifact contains prohibited material"
                ) from exc


def _read_cases(path: Path) -> list[dict[str, Any]]:
    rows: list[dict[str, Any]] = []
    for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
        if not line.strip():
            continue
        try:
            value = json.loads(line)
        except json.JSONDecodeError as exc:
            raise VisibleArtifactError("invalid visible case JSONL at line {}".format(number)) from exc
        if not isinstance(value, dict):
            raise VisibleArtifactError("visible case JSONL rows must be objects")
        rows.append(value)
    return rows


def load_useriam_cases(root: str | Path) -> list[UserIAMCase]:
    """Load only agent-visible case metadata, never labels or upstream artifacts."""

    dataset_root = Path(root)
    validate_agent_visible_artifacts(dataset_root)
    agent_root = dataset_root / "agent_visible"
    rows = _read_cases(agent_root / "cases.jsonl")
    cases: list[UserIAMCase] = []
    for row in rows:
        leaked = sorted(set(row).intersection(FORBIDDEN_AGENT_FIELD_NAMES))
        if leaked:
            raise VisibleArtifactError("visible case metadata contains prohibited fields")
        source_path = str(row.get("source_path", ""))
        candidate = (agent_root / source_path).resolve()
        try:
            candidate.relative_to(agent_root.resolve())
        except ValueError as exc:
            raise VisibleArtifactError("visible source path escapes agent-visible root") from exc
        if not candidate.is_file():
            raise VisibleArtifactError("visible source file is missing: {}".format(source_path))
        cases.append(
            UserIAMCase(
                case_id=str(row["case_id"]),
                source_path=source_path,
                task=str(row["task"]),
                language=str(row["language"]),
                subsystem=str(row["subsystem"]),
            )
        )
    if len({case.case_id for case in cases}) != len(cases):
        raise VisibleArtifactError("duplicate visible case id")
    return sorted(cases, key=lambda case: case.case_id)


def validate_dataset_for_controller(root: str | Path) -> None:
    """Validate the full dataset before a run; never hand its result to an agent."""

    validate_useriam_interface_token_dataset(root)
    validate_agent_visible_artifacts(root)
