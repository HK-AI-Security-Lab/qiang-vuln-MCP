from __future__ import annotations

import json
import os
import stat
import sys
from collections.abc import Mapping
from pathlib import Path

import pytest

import code_knowledge.legacy as code_knowledge
from code_knowledge.openant import ProviderError, SubprocessOpenAntRunner
from code_knowledge.source_access import (
    SourceBudgetExceeded,
    SourceSnapshotMismatch,
    capture_source_snapshot,
)


class FakeGitCommandRunner:
    def __init__(self, *, head: str, status: str = "") -> None:
        self.head = head
        self.status = status
        self.calls: list[tuple[tuple[str, ...], Path]] = []

    def run(self, command: tuple[str, ...], cwd: Path) -> str:
        self.calls.append((tuple(command), Path(cwd)))
        if tuple(command) == ("git", "rev-parse", "HEAD"):
            return self.head + "\n"
        if tuple(command) == ("git", "status", "--porcelain"):
            return self.status
        raise AssertionError("unexpected command: {}".format(command))


class MutatingParserRunner:
    """Simulates an analyzer that writes ignored working files beside source."""

    def __init__(self, output: dict) -> None:
        self.output = output
        self.roots: list[Path] = []
        self.output_roots: list[Path] = []

    def run(self, repository_root: Path, output_root: Path) -> dict:
        self.roots.append(repository_root)
        self.output_roots.append(output_root)
        (output_root / "parser-ignored-output.tmp").write_text(
            "parser output", encoding="utf-8"
        )
        return self.output


def _analyzer_output() -> dict:
    return {
        "source_commit": "provider-commit-is-overridden",
        "provider_version": "readonly-test-provider",
        "functions": [
            {
                "id": "handler",
                "name": "handler",
                "signature": "void handler()",
                "file_path": "src/handler.cpp",
                "start_line": 1,
                "end_line": 3,
                "is_entry_point": True,
            }
        ],
    }


def test_readonly_checkout_validates_git_and_persists_an_external_manifest(
    tmp_path: Path,
) -> None:
    validate_and_index = getattr(code_knowledge, "validate_and_index_readonly_checkout", None)
    assert callable(validate_and_index)

    repository = tmp_path / "target"
    source_path = repository / "src" / "handler.cpp"
    source_path.parent.mkdir(parents=True)
    source_path.write_text("void handler()\n{\n}\n", encoding="utf-8")
    source_before = source_path.read_bytes()
    output_root = tmp_path / "artifacts"
    expected_commit = "a" * 40
    command_runner = FakeGitCommandRunner(head=expected_commit)

    result = validate_and_index(
        repo_path=repository,
        expected_commit=expected_commit,
        analyzer_output=_analyzer_output(),
        output_root=output_root,
        command_runner=command_runner,
    )

    manifest = json.loads((output_root / "manifest.json").read_text(encoding="utf-8"))
    assert result.source_commit == expected_commit
    assert result.artifact_hash == manifest["artifact_hash"]
    assert manifest["source_commit"] == expected_commit
    assert source_path.read_bytes() == source_before
    assert [command for command, _ in command_runner.calls] == [
        ("git", "rev-parse", "HEAD"),
        ("git", "status", "--porcelain"),
        ("git", "status", "--porcelain"),
    ]
    assert all(cwd == repository.resolve() for _, cwd in command_runner.calls)
    assert all(command[:2] == ("git", "rev-parse") or command[:2] == ("git", "status") for command, _ in command_runner.calls)

    with pytest.raises(RuntimeError, match="commit"):
        validate_and_index(
            repo_path=repository,
            expected_commit="b" * 40,
            analyzer_output=_analyzer_output(),
            output_root=tmp_path / "mismatch",
            command_runner=FakeGitCommandRunner(head=expected_commit),
        )
    with pytest.raises(RuntimeError, match="clean"):
        validate_and_index(
            repo_path=repository,
            expected_commit=expected_commit,
            analyzer_output=_analyzer_output(),
            output_root=tmp_path / "dirty",
            command_runner=FakeGitCommandRunner(head=expected_commit, status=" M src/handler.cpp\n"),
        )


def test_readonly_checkout_gives_mutating_parser_an_external_copy_only(tmp_path: Path) -> None:
    validate_and_index = getattr(code_knowledge, "validate_and_index_readonly_checkout", None)
    assert callable(validate_and_index)

    repository = tmp_path / "target"
    source_path = repository / "src" / "handler.cpp"
    source_path.parent.mkdir(parents=True)
    source_path.write_text("void handler()\n{\n}\n", encoding="utf-8")
    parser = MutatingParserRunner(_analyzer_output())

    validate_and_index(
        repo_path=repository,
        expected_commit="a" * 40,
        output_root=tmp_path / "artifacts",
        parser_runner=parser,
        command_runner=FakeGitCommandRunner(head="a" * 40),
    )

    assert parser.roots
    assert parser.roots == [parser.roots[0].resolve()]
    assert parser.roots[0] != repository.resolve()
    assert not parser.roots[0].is_relative_to(repository.resolve())
    assert parser.output_roots == [parser.output_roots[0].resolve()]
    assert parser.output_roots[0] != parser.roots[0]
    assert not (repository / "parser-ignored-output.tmp").exists()
    assert source_path.read_text(encoding="utf-8") == "void handler()\n{\n}\n"


@pytest.mark.skipif(os.name != "posix", reason="POSIX immutable-copy behavior")
def test_readonly_checkout_rejects_parser_functions_from_generated_copy_files(
    tmp_path: Path,
) -> None:
    validate_and_index = getattr(code_knowledge, "validate_and_index_readonly_checkout", None)
    assert callable(validate_and_index)

    repository = tmp_path / "target"
    source_path = repository / "src" / "handler.cpp"
    source_path.parent.mkdir(parents=True)
    source_path.write_text("void handler()\n{\n}\n", encoding="utf-8")
    source_before = source_path.read_bytes()

    class GeneratedSourceRunner:
        def run(self, repository_root: Path, _: Path) -> dict:
            (repository_root / "parser-generated.cpp").write_text(
                "void generated()\n{\n}\n", encoding="utf-8"
            )
            output = _analyzer_output()
            output["functions"][0]["file_path"] = "parser-generated.cpp"
            output["functions"][0]["name"] = "generated"
            output["functions"][0]["signature"] = "void generated()"
            return output

    with pytest.raises(ProviderError, match="trusted parser runner failed"):
        validate_and_index(
            repo_path=repository,
            expected_commit="a" * 40,
            output_root=tmp_path / "artifacts",
            parser_runner=GeneratedSourceRunner(),
            command_runner=FakeGitCommandRunner(head="a" * 40),
        )
    assert source_path.read_bytes() == source_before


def test_readonly_checkout_rejects_output_symlink_that_resolves_inside_target(
    tmp_path: Path,
) -> None:
    validate_and_index = getattr(code_knowledge, "validate_and_index_readonly_checkout", None)
    assert callable(validate_and_index)

    repository = tmp_path / "target"
    source_path = repository / "src" / "handler.cpp"
    source_path.parent.mkdir(parents=True)
    source_path.write_text("void handler()\n{\n}\n", encoding="utf-8")
    output_link = tmp_path / "output-link"
    try:
        output_link.symlink_to(repository, target_is_directory=True)
    except OSError:
        pytest.skip("symlinks are unavailable in this test environment")

    with pytest.raises(RuntimeError, match="outside"):
        validate_and_index(
            repo_path=repository,
            expected_commit="a" * 40,
            analyzer_output=_analyzer_output(),
            output_root=output_link / "artifacts",
            command_runner=FakeGitCommandRunner(head="a" * 40),
        )


def test_readonly_copy_excludes_git_metadata_and_external_symlink_from_parser(
    tmp_path: Path,
) -> None:
    validate_and_index = getattr(code_knowledge, "validate_and_index_readonly_checkout", None)
    assert callable(validate_and_index)

    repository = tmp_path / "target"
    source_path = repository / "src" / "handler.cpp"
    source_path.parent.mkdir(parents=True)
    source_path.write_text("void handler()\n{\n}\n", encoding="utf-8")
    (repository / ".git").mkdir()
    (repository / ".git" / "HEAD").write_text("sensitive metadata", encoding="utf-8")
    outside = tmp_path / "outside.cpp"
    outside.write_text("secret", encoding="utf-8")
    external_link = repository / "src" / "external.cpp"
    try:
        external_link.symlink_to(outside)
    except OSError:
        pytest.skip("symlinks are unavailable in this test environment")

    class InspectingParser:
        def run(self, repository_root: Path, _: Path) -> dict:
            assert not (repository_root / ".git").exists()
            assert not os.path.lexists(repository_root / "src" / "external.cpp")
            return _analyzer_output()

    result = validate_and_index(
        repo_path=repository,
        expected_commit="a" * 40,
        output_root=tmp_path / "artifacts",
        parser_runner=InspectingParser(),
        command_runner=FakeGitCommandRunner(head="a" * 40),
    )

    omissions = {(item["path"], item["reason"]) for item in result.manifest["copy_omissions"]}
    assert (".git", "git_metadata") in omissions
    assert ("src/external.cpp", "symlink") in omissions


def test_source_snapshot_detects_equal_size_rewrite_with_restored_mtime(tmp_path: Path) -> None:
    source = tmp_path / "source.cpp"
    source.write_text("int one = 1;\n", encoding="utf-8")
    snapshot = capture_source_snapshot(tmp_path)
    original_stat = source.stat()
    source.write_text("int two = 2;\n", encoding="utf-8")
    os.utime(source, ns=(original_stat.st_atime_ns, original_stat.st_mtime_ns))

    with pytest.raises(SourceSnapshotMismatch, match="changed"):
        snapshot.verify_metadata()


def test_snapshot_limits_abort_empty_directory_fanout_and_depth_before_queue_growth(
    tmp_path: Path,
) -> None:
    for index in range(3):
        (tmp_path / "fanout" / "dir-{}".format(index)).mkdir(parents=True)
    with pytest.raises(SourceBudgetExceeded, match="directory count"):
        capture_source_snapshot(tmp_path, max_directories=2)

    nested = tmp_path / "nested" / "one" / "two"
    nested.mkdir(parents=True)
    with pytest.raises(SourceBudgetExceeded, match="depth"):
        capture_source_snapshot(tmp_path, max_depth=2)


def test_code_index_limits_abort_before_copying_or_calling_parser(tmp_path: Path) -> None:
    from code_knowledge.readonly import CodeIndexLimits

    repository = tmp_path / "target"
    source_path = repository / "src" / "handler.cpp"
    source_path.parent.mkdir(parents=True)
    source_path.write_text("x" * 33, encoding="utf-8")
    called = False

    class CountingParser:
        def run(self, _: Path, __: Path) -> dict:
            nonlocal called
            called = True
            return _analyzer_output()

    with pytest.raises(RuntimeError, match="file limit"):
        code_knowledge.validate_and_index_readonly_checkout(
            repo_path=repository,
            expected_commit="a" * 40,
            output_root=tmp_path / "artifacts",
            parser_runner=CountingParser(),
            command_runner=FakeGitCommandRunner(head="a" * 40),
            resource_limits=CodeIndexLimits(max_file_bytes=32),
        )

    assert called is False
    assert not (tmp_path / "artifacts").exists()


def test_code_index_bounds_serialized_artifacts_before_creating_output_root(tmp_path: Path) -> None:
    from code_knowledge.readonly import CodeIndexLimits

    repository = tmp_path / "target"
    source_path = repository / "src" / "handler.cpp"
    source_path.parent.mkdir(parents=True)
    source_path.write_text("void handler()\n{\n}\n", encoding="utf-8")
    output_root = tmp_path / "artifacts"

    with pytest.raises(ValueError, match="output exceeds"):
        code_knowledge.validate_and_index_readonly_checkout(
            repo_path=repository,
            expected_commit="a" * 40,
            output_root=output_root,
            analyzer_output=_analyzer_output(),
            command_runner=FakeGitCommandRunner(head="a" * 40),
            resource_limits=CodeIndexLimits(max_output_bytes=1),
        )

    assert not output_root.exists()


@pytest.mark.parametrize(
    ("script", "expected_stream"),
    [
        ("import sys; sys.stdout.write('x' * 128)", "stdout"),
        ("import sys; sys.stderr.write('x' * 128)", "stderr"),
    ],
)
def test_subprocess_openant_runner_bounds_output_before_json_parsing(
    tmp_path: Path, script: str, expected_stream: str
) -> None:
    runner = SubprocessOpenAntRunner(
        [sys.executable, "-c", script],
        max_stdout_bytes=32,
        max_stderr_bytes=32,
    )

    with pytest.raises(ProviderError, match="{} exceeds".format(expected_stream)):
        runner.run(tmp_path)


def test_subprocess_openant_runner_kills_timed_out_and_oversized_workspaces(
    tmp_path: Path,
) -> None:
    source_root = tmp_path / "source"
    output_root = tmp_path / "output"
    source_root.mkdir()
    output_root.mkdir()
    sleeping = SubprocessOpenAntRunner(
        [sys.executable, "-c", "import time; time.sleep(2)"],
        timeout_seconds=0.05,
        workspace_poll_interval_seconds=0.01,
    )
    with pytest.raises(ProviderError, match="timed out"):
        sleeping.run(source_root, output_root)

    oversized = SubprocessOpenAntRunner(
        [
            sys.executable,
            "-c",
            (
                "from pathlib import Path; import sys, time; "
                "Path(sys.argv[-1], 'oversized.bin').write_bytes(b'x' * 33); time.sleep(2)"
            ),
        ],
        timeout_seconds=2.0,
        workspace_poll_interval_seconds=0.01,
        max_workspace_file_bytes=32,
    )
    with pytest.raises(ProviderError, match="workspace exceeds"):
        oversized.run(source_root, output_root)


def test_reparse_point_metadata_is_treated_as_an_unsafe_link(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    import code_knowledge.source_access as source_access
    from code_knowledge.source_access import SourceRootViolation, is_unsafe_link

    class ReparsePointStat:
        st_file_attributes = 0x0400

    assert is_unsafe_link(tmp_path / "junction", ReparsePointStat()) is True

    class ReparsePointEntry:
        name = "junction"
        path = str(tmp_path / "junction")

        def stat(self, *, follow_symlinks: bool) -> ReparsePointStat:
            assert follow_symlinks is False
            return ReparsePointStat()

        def is_dir(self, *, follow_symlinks: bool) -> bool:
            return False

        def is_file(self, *, follow_symlinks: bool) -> bool:
            return True

    class Scan:
        def __enter__(self) -> list[ReparsePointEntry]:
            return [ReparsePointEntry()]

        def __exit__(self, *_: object) -> None:
            return None

    monkeypatch.setattr(source_access.os, "scandir", lambda _: Scan())
    omitted = capture_source_snapshot(tmp_path, symlink_policy="omit")
    assert omitted.entries == ()
    assert [(item.path, item.reason) for item in omitted.omissions] == [
        ("junction", "reparse_point")
    ]
    with pytest.raises(SourceRootViolation, match="unsafe link"):
        capture_source_snapshot(tmp_path, symlink_policy="reject")


def test_readonly_checkout_rejects_corrupted_source_before_adapter_reads_runner_result(
    tmp_path: Path,
) -> None:
    repository = tmp_path / "target"
    source_path = repository / "src" / "handler.cpp"
    source_path.parent.mkdir(parents=True)
    source_path.write_text("void handler()\n{\n}\n", encoding="utf-8")

    class ExplodingPayload(Mapping[str, object]):
        def __getitem__(self, _: str) -> object:
            raise AssertionError("adapter must not read a corrupt runner result")

        def __iter__(self):
            raise AssertionError("adapter must not read a corrupt runner result")

        def __len__(self) -> int:
            return 1

    class CorruptingRunner:
        def run(self, parser_source: Path, parser_output: Path) -> Mapping[str, object]:
            assert parser_source != parser_output
            assert not (parser_source / "src" / "handler.cpp").stat().st_mode & stat.S_IWUSR
            damaged = parser_source / "src" / "handler.cpp"
            damaged.chmod(0o600)
            damaged.write_text("void corrupt()\n{\n}\n", encoding="utf-8")
            return ExplodingPayload()

    with pytest.raises(RuntimeError, match="source snapshot"):
        code_knowledge.validate_and_index_readonly_checkout(
            repo_path=repository,
            expected_commit="a" * 40,
            output_root=tmp_path / "artifacts",
            parser_runner=CorruptingRunner(),
            command_runner=FakeGitCommandRunner(head="a" * 40),
        )


def test_readonly_checkout_rejects_oversized_parser_output_before_adapter_reads_result(
    tmp_path: Path,
) -> None:
    from code_knowledge.readonly import CodeIndexLimits

    repository = tmp_path / "target"
    source_path = repository / "src" / "handler.cpp"
    source_path.parent.mkdir(parents=True)
    source_path.write_text("void handler()\n{\n}\n", encoding="utf-8")

    class ExplodingPayload(Mapping[str, object]):
        def __getitem__(self, _: str) -> object:
            raise AssertionError("adapter must not read an oversized runner result")

        def __iter__(self):
            raise AssertionError("adapter must not read an oversized runner result")

        def __len__(self) -> int:
            return 1

    class InflatingRunner:
        def run(self, _: Path, parser_output: Path) -> Mapping[str, object]:
            (parser_output / "output.bin").write_bytes(b"x" * 33)
            return ExplodingPayload()

    with pytest.raises(RuntimeError, match="output"):
        code_knowledge.validate_and_index_readonly_checkout(
            repo_path=repository,
            expected_commit="a" * 40,
            output_root=tmp_path / "artifacts",
            parser_runner=InflatingRunner(),
            command_runner=FakeGitCommandRunner(head="a" * 40),
            resource_limits=CodeIndexLimits(max_file_bytes=32),
        )
