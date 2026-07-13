"""Contract tests for the auditable UserIAM InterfaceToken baseline dataset."""

from __future__ import annotations

import hashlib
import json
import shutil
import sys
from pathlib import Path

import pytest

PROJECT_ROOT = Path(__file__).resolve().parents[2]
SRC_ROOT = PROJECT_ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from experiment.openharmony_rq1.useriam_dataset import (
    DatasetValidationError,
    load_useriam_interface_token_dataset,
    validate_useriam_interface_token_dataset,
)


DATASET_ROOT = PROJECT_ROOT / "data" / "eval" / "openharmony_useriam_interface_token"


@pytest.fixture(scope="module")
def dataset():
    return load_useriam_interface_token_dataset(DATASET_ROOT)


def _read_jsonl(path: Path) -> list[dict[str, object]]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def test_dataset_declares_two_real_snapshots_and_eight_synthetic_variants(dataset) -> None:
    assert dataset.manifest["dataset_id"] == "openharmony_useriam_interface_token"
    assert dataset.manifest["vulnerability_class"] == "missing_ipc_interface_token_validation"
    assert dataset.manifest["real_sample_count"] == 2
    assert dataset.manifest["synthetic_variant_count"] == 8
    assert {row["case_id"] for row in dataset.cases} == {
        "oh-useriam-ipc-001",
        "oh-useriam-ipc-002",
        "oh-useriam-ipc-s01",
        "oh-useriam-ipc-s02",
        "oh-useriam-ipc-s03",
        "oh-useriam-ipc-s04",
        "oh-useriam-ipc-s05",
        "oh-useriam-ipc-s06",
        "oh-useriam-ipc-s07",
        "oh-useriam-ipc-s08",
    }
    assert len(dataset.ground_truth) == len(dataset.cases) == 10


def test_manifest_defines_dataset_acceptance_criteria(dataset) -> None:
    assert dataset.manifest["acceptance_criteria"] == [
        "both real samples are pinned to the documented upstream patch pair",
        "exactly eight local synthetic variants cover the documented gate behaviors",
        "agent-visible inputs contain no labels, target commits, issue identifier, or patch subject",
        "every preserved upstream artifact has a recorded SHA-256 digest",
        "all dataset contract tests pass",
    ]


def test_real_patch_pair_is_fixed_to_public_upstream_commits(dataset) -> None:
    provenance = dataset.provenance
    assert provenance["repository"]["url"] == (
        "https://github.com/openharmony/useriam_auth_executor_mgr"
    )
    assert provenance["real_patch_pair"] == {
        "before_commit": "664eec570e797e20ebed78deb5543c2851a05492",
        "after_commit": "f599649d62ae7dfc99863c4a48df7023a00ce0fe",
        "after_subject": "fix interface secure",
        "target_path": "frameworks/kitsimpl/src/query_callback_stub.cpp",
    }
    assert dataset.real_snapshot_ids == {"oh-useriam-ipc-001", "oh-useriam-ipc-002"}


def test_real_snapshots_preserve_the_security_relevant_patch_semantics(dataset) -> None:
    before = dataset.source_for("oh-useriam-ipc-001")
    after = dataset.source_for("oh-useriam-ipc-002")

    assert "ReadInterfaceToken" not in before
    assert "ReadInterfaceToken" in after
    assert "GetDescriptor()" in after
    assert after.index("ReadInterfaceToken") < after.index("switch (code)")
    assert "query_callback_proxy.cpp" in dataset.patch_text
    assert "WriteInterfaceToken" in dataset.patch_text


def test_agent_visible_inputs_cannot_contain_labels_or_patch_identifiers(dataset) -> None:
    agent_text = "\n".join(
        path.read_text(encoding="utf-8")
        for path in sorted(dataset.agent_visible_root.rglob("*"))
        if path.is_file()
    ).lower()

    forbidden = (
        "664eec570e797e20ebed78deb5543c2851a05492",
        "f599649d62ae7dfc99863c4a48df7023a00ce0fe",
        "i4wqo1",
        "fix interface secure",
        '"verdict"',
        '"expected_code_evidence"',
        '"synthetic_variant"',
    )
    assert all(marker not in agent_text for marker in forbidden)


def test_ground_truth_contains_labels_and_marks_synthetic_records(dataset) -> None:
    truth_by_case = {row["case_id"]: row for row in dataset.ground_truth}
    assert truth_by_case["oh-useriam-ipc-001"]["verdict"] == "vulnerable"
    assert truth_by_case["oh-useriam-ipc-002"]["verdict"] == "not_vulnerable"
    synthetic = [
        row
        for row in truth_by_case.values()
        if row["sample_origin"] == "synthetic_variant"
    ]
    assert len(synthetic) == 8
    assert {row["variant_category"] for row in synthetic} == {
        "missing_validation",
        "wrong_expected_token",
        "validation_after_dispatch",
        "partial_branch_validation",
        "correct_pre_dispatch_validation",
        "delegated_protection",
        "empty_token_accepted",
        "proxy_only_assumption",
    }


def test_provenance_hashes_cover_every_preserved_upstream_artifact(dataset) -> None:
    artifact_root = dataset.ground_truth_root / "upstream_artifacts"
    actual = {
        path.relative_to(dataset.ground_truth_root).as_posix(): hashlib.sha256(
            path.read_bytes()
        ).hexdigest()
        for path in sorted(artifact_root.rglob("*"))
        if path.is_file()
    }
    assert dataset.provenance["artifact_sha256"] == actual


def test_validator_rejects_ground_truth_leak_in_agent_visible_tree(tmp_path: Path) -> None:
    copied_root = tmp_path / DATASET_ROOT.name
    shutil.copytree(DATASET_ROOT, copied_root)
    leaked_case = copied_root / "agent_visible" / "cases.jsonl"
    rows = _read_jsonl(leaked_case)
    rows[0]["verdict"] = "vulnerable"
    leaked_case.write_text(
        "".join(json.dumps(row, ensure_ascii=False) + "\n" for row in rows),
        encoding="utf-8",
    )

    with pytest.raises(DatasetValidationError, match="agent-visible"):
        validate_useriam_interface_token_dataset(copied_root)


def test_validator_rejects_tampered_upstream_artifact(tmp_path: Path) -> None:
    copied_root = tmp_path / DATASET_ROOT.name
    shutil.copytree(DATASET_ROOT, copied_root)
    patch_path = copied_root / "ground_truth_only" / "upstream_artifacts" / "f599649d.patch"
    patch_path.write_text(
        patch_path.read_text(encoding="utf-8") + "\nlocal alteration\n",
        encoding="utf-8",
    )

    with pytest.raises(DatasetValidationError, match="SHA-256"):
        validate_useriam_interface_token_dataset(copied_root)
