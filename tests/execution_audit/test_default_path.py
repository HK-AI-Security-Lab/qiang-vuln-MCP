from __future__ import annotations

from execution_audit import default_audit_path


def test_default_audit_path_does_not_trust_run_id_as_a_filesystem_path() -> None:
    path = default_audit_path("documents", "../../shared agent / run")

    assert path.parent.as_posix() == ".artifacts/mcp-audit"
    assert ".." not in path.name
    assert "/" not in path.name and "\\" not in path.name
    assert path.name.startswith("documents-shared-agent-run-")
    assert path.suffix == ".jsonl"
