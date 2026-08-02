from __future__ import annotations

import importlib
import importlib.util
from pathlib import Path


class FakeGitCommandRunner:
    def __init__(self, *, commit: str) -> None:
        self.commit = commit
        self.calls: list[tuple[tuple[str, ...], Path]] = []

    def run(self, command: tuple[str, ...], cwd: Path) -> str:
        self.calls.append((tuple(command), Path(cwd)))
        if command == ("git", "rev-parse", "HEAD"):
            return self.commit + "\n"
        if command == ("git", "status", "--porcelain"):
            return ""
        raise AssertionError("unexpected Git command: {}".format(command))


def _smoke_module():
    name = "smoke_useriam_pin_auth_codegraph"
    assert importlib.util.find_spec(name) is not None, "smoke script module must be available"
    return importlib.import_module(name)


def test_smoke_helper_derives_a_confined_source_slice_and_preserves_checkout(
    tmp_path: Path,
) -> None:
    smoke = _smoke_module()
    repository = tmp_path / "useriam_pin_auth"
    source = repository / "src" / "pin_auth.cpp"
    source.parent.mkdir(parents=True)
    source.write_text("int VerifyPin() {\n  return 0;\n}\n", encoding="utf-8")
    source_before = source.read_bytes()
    expected_commit = "a" * 40
    git = FakeGitCommandRunner(commit=expected_commit)

    analyzer_output = smoke.build_source_slice_analyzer_output(repository)
    result = smoke.run_smoke(
        repo_path=repository,
        expected_commit=expected_commit,
        output_dir=tmp_path / "artifacts",
        command_runner=git,
    )

    function = analyzer_output["functions"][0]
    assert function["file_path"] == "src/pin_auth.cpp"
    assert function["start_line"] == function["end_line"] == 1
    assert function["source"] == "int VerifyPin() {"
    assert result["source_commit"] == expected_commit
    assert result["manifest"]["source_commit"] == expected_commit
    assert result["artifact_hash"] == result["manifest"]["artifact_hash"]
    assert result["before"] == result["after"] == {
        "head": expected_commit,
        "status": "",
    }
    assert source.read_bytes() == source_before
    assert [command for command, _ in git.calls].count(("git", "rev-parse", "HEAD")) >= 3
    assert [command for command, _ in git.calls].count(("git", "status", "--porcelain")) >= 3
