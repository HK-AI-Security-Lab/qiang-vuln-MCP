"""Validate and index a Git checkout without writing into its source tree."""

from __future__ import annotations

import subprocess
import tempfile
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Mapping, Protocol, Sequence, runtime_checkable

from .contracts import CodeGraph
from .openant import OpenAntAdapter, ProviderError
from .source_access import (
    SourceBudgetExceeded,
    SourceSnapshot,
    SourceSnapshotMismatch,
    capture_source_snapshot,
    repository_identity,
)
from .store import CodeGraphStore


class ReadOnlyCheckoutError(RuntimeError):
    """A checkout is not the immutable source snapshot required for indexing."""


@runtime_checkable
class GitCommandRunner(Protocol):
    """Injected boundary for the two read-only Git metadata queries."""

    def run(self, command: Sequence[str], cwd: Path) -> str:
        """Run a Git command in ``cwd`` and return stdout."""


@runtime_checkable
class TrustedParserRunner(Protocol):
    """Trusted in-process test/integration callback; never an external command boundary."""

    def run(self, source_root: Path, output_root: Path) -> Mapping[str, Any]:
        """Analyze ``source_root`` and place optional artifacts under ``output_root``."""


class SubprocessGitCommandRunner:
    """Default command runner for read-only Git metadata commands."""

    def run(self, command: Sequence[str], cwd: Path) -> str:
        try:
            completed = subprocess.run(
                list(command),
                cwd=str(cwd),
                check=False,
                capture_output=True,
                text=True,
            )
        except OSError as exc:
            raise ReadOnlyCheckoutError("git metadata query failed: {}".format(exc)) from exc
        if completed.returncode:
            detail = completed.stderr.strip() or "exit {}".format(completed.returncode)
            raise ReadOnlyCheckoutError("git metadata query failed: {}".format(detail))
        return completed.stdout


@dataclass(frozen=True)
class ReadOnlyCheckoutResult:
    """Persisted graph metadata derived from one validated source checkout."""

    repo_path: Path
    source_commit: str
    graph: CodeGraph
    artifact_hash: str
    manifest: Mapping[str, Any]


@dataclass(frozen=True)
class CodeIndexLimits:
    """Bound parsing work before a disposable source copy is created."""

    max_file_bytes: int = 1 * 1024 * 1024
    max_visible_files: int = 10_000
    max_tree_bytes: int = 64 * 1024 * 1024
    max_directories: int = 10_000
    max_depth: int = 64
    max_output_bytes: int = 8 * 1024 * 1024

    def __post_init__(self) -> None:
        for field_name, value in vars(self).items():
            if not isinstance(value, int) or isinstance(value, bool) or value < 1:
                raise ValueError("{} must be a positive integer".format(field_name))


class _StaticAnalyzerOutputRunner:
    def __init__(self, analyzer_output: Mapping[str, Any]) -> None:
        self.analyzer_output = analyzer_output

    def run(self, source_root: Path, output_root: Path) -> Mapping[str, Any]:
        return self.analyzer_output


def _git_output(
    command_runner: GitCommandRunner, command: tuple[str, ...], repository: Path
) -> str:
    try:
        output = command_runner.run(command, repository)
    except ReadOnlyCheckoutError:
        raise
    except Exception as exc:
        raise ReadOnlyCheckoutError("git metadata query failed: {}".format(exc)) from exc
    if not isinstance(output, str):
        raise ReadOnlyCheckoutError("git metadata query must return text")
    return output


def _is_within(path: Path, root: Path) -> bool:
    try:
        path.relative_to(root)
    except ValueError:
        return False
    return True


def _copy_snapshot(snapshot: SourceSnapshot, destination: Path, *, max_file_bytes: int) -> None:
    """Copy only snapshot-listed regular files into a fresh parser workspace."""
    destination.mkdir(parents=True, exist_ok=False)
    for entry in snapshot.entries:
        output = destination / entry.path
        output.parent.mkdir(parents=True, exist_ok=True)
        try:
            output.write_bytes(snapshot.read_bytes(entry.path, max_file_bytes=max_file_bytes))
        except OSError as exc:
            raise ReadOnlyCheckoutError("unable to create parser copy") from exc


def _make_snapshot_readonly(snapshot: SourceSnapshot, destination: Path) -> None:
    """Best-effort portable write protection; Python cannot impose an OS quota."""
    directories = {destination}
    try:
        for entry in snapshot.entries:
            copied = destination / entry.path
            copied.chmod(0o444)
            parent = copied.parent
            while True:
                directories.add(parent)
                if parent == destination:
                    break
                parent = parent.parent
        for directory in sorted(directories, key=lambda item: len(item.parts), reverse=True):
            directory.chmod(0o555)
    except OSError as exc:
        raise ReadOnlyCheckoutError("unable to make parser source copy read-only") from exc


def _scan_parser_workspace(
    source_root: Path, output_root: Path, *, limits: CodeIndexLimits
) -> tuple[SourceSnapshot, SourceSnapshot]:
    """Bound both workspaces before any parser payload reaches the adapter."""
    try:
        source = capture_source_snapshot(
            source_root,
            max_file_bytes=limits.max_file_bytes,
            max_visible_files=limits.max_visible_files,
            max_tree_bytes=limits.max_tree_bytes,
            max_directories=limits.max_directories,
            max_depth=limits.max_depth,
        )
        output = capture_source_snapshot(
            output_root,
            max_file_bytes=limits.max_file_bytes,
            max_visible_files=limits.max_visible_files,
            max_tree_bytes=limits.max_tree_bytes,
            max_directories=limits.max_directories,
            max_depth=limits.max_depth,
        )
    except SourceBudgetExceeded as exc:
        raise ReadOnlyCheckoutError("parser workspace exceeds configured output limits") from exc
    return source, output


def validate_and_index_readonly_checkout(
    *,
    repo_path: Path,
    expected_commit: str,
    output_root: Path,
    analyzer_output: Mapping[str, Any] | None = None,
    parser_runner: TrustedParserRunner | None = None,
    command_runner: GitCommandRunner | None = None,
    resource_limits: CodeIndexLimits | None = None,
) -> ReadOnlyCheckoutResult:
    """Validate a clean checkout, index it, and persist artifacts outside it.

    Exactly one analyzer input is required: a precomputed analyzer mapping or
    an injected trusted in-process parser callback. External commands must use
    ``SubprocessOpenAntRunner`` for timeout and live workspace monitoring.
    This function invokes only ``git rev-parse
    HEAD`` and ``git status --porcelain`` for repository metadata and rejects
    an output location beneath the source checkout.
    """

    if not isinstance(expected_commit, str) or not expected_commit.strip():
        raise ReadOnlyCheckoutError("expected commit is required")
    if (analyzer_output is None) == (parser_runner is None):
        raise ReadOnlyCheckoutError("provide exactly one analyzer output or parser runner")

    try:
        repository = Path(repo_path).resolve(strict=True)
    except OSError as exc:
        raise ReadOnlyCheckoutError("repository path is unavailable") from exc
    if not repository.is_dir():
        raise ReadOnlyCheckoutError("repository path must be a directory")

    artifact_root = Path(output_root).resolve()
    if _is_within(artifact_root, repository):
        raise ReadOnlyCheckoutError("artifact output must be outside the source checkout")

    git = command_runner or SubprocessGitCommandRunner()
    limits = resource_limits or CodeIndexLimits()
    actual_commit = _git_output(git, ("git", "rev-parse", "HEAD"), repository).strip()
    if actual_commit != expected_commit:
        raise ReadOnlyCheckoutError("checkout commit does not match expected commit")
    if _git_output(git, ("git", "status", "--porcelain"), repository).strip():
        raise ReadOnlyCheckoutError("checkout must be clean before indexing")
    try:
        source_snapshot = capture_source_snapshot(
            repository,
            max_file_bytes=limits.max_file_bytes,
            max_visible_files=limits.max_visible_files,
            max_tree_bytes=limits.max_tree_bytes,
            max_directories=limits.max_directories,
            max_depth=limits.max_depth,
            symlink_policy="omit",
        )
    except SourceBudgetExceeded as exc:
        raise ReadOnlyCheckoutError(str(exc)) from exc

    runner: TrustedParserRunner
    if analyzer_output is not None:
        runner = _StaticAnalyzerOutputRunner(analyzer_output)
    else:
        runner = parser_runner  # type: ignore[assignment]

    # ``parser_runner`` is trusted test/integration code, not a sandbox boundary.
    # It receives only a disposable copy; external commands use the monitored
    # ``SubprocessOpenAntRunner`` production path instead.
    with tempfile.TemporaryDirectory(prefix="dig-code-index-") as temporary_directory:
        temporary_root = Path(temporary_directory).resolve(strict=True)
        if _is_within(temporary_root, repository):
            raise ReadOnlyCheckoutError("temporary parser copy must be outside the source checkout")
        parser_repository = temporary_root / "source"
        parser_output = temporary_root / "output"
        try:
            _copy_snapshot(
                source_snapshot,
                parser_repository,
                max_file_bytes=limits.max_file_bytes,
            )
            parser_output.mkdir()
            _make_snapshot_readonly(source_snapshot, parser_repository)
        except OSError as exc:
            raise ReadOnlyCheckoutError("unable to create parser copy") from exc
        parser_snapshot, _ = _scan_parser_workspace(
            parser_repository, parser_output, limits=limits
        )
        try:
            parser_output_payload = runner.run(parser_repository, parser_output)
        except ProviderError:
            raise
        except Exception as exc:
            raise ProviderError("trusted parser runner failed: {}".format(exc)) from exc
        post_parser_snapshot, _ = _scan_parser_workspace(
            parser_repository, parser_output, limits=limits
        )
        if post_parser_snapshot.content_hash != parser_snapshot.content_hash:
            raise ReadOnlyCheckoutError("parser modified the source snapshot")
        if not isinstance(parser_output_payload, Mapping):
            raise ReadOnlyCheckoutError("parser result must be a mapping")
        graph = OpenAntAdapter(_StaticAnalyzerOutputRunner(parser_output_payload)).normalize(
            parser_output_payload,
            repository_root=parser_repository,
            source_commit=actual_commit,
            repository_identity=repository_identity(repository),
            source_snapshot_hash=parser_snapshot.content_hash,
        )
        if any(not parser_snapshot.contains(entity.path) for entity in graph.entities):
            raise ReadOnlyCheckoutError("parser function is outside the source snapshot")
        try:
            parser_snapshot.verify_metadata()
        except SourceSnapshotMismatch as exc:
            raise ReadOnlyCheckoutError("parser modified the source snapshot") from exc
        store = CodeGraphStore(artifact_root, max_output_bytes=limits.max_output_bytes)
        artifact_hash = store.write(
            graph,
            manifest_metadata=(
                {"copy_omissions": [asdict(omission) for omission in source_snapshot.omissions]}
                if source_snapshot.omissions
                else None
            ),
        )

    if _git_output(git, ("git", "status", "--porcelain"), repository).strip():
        raise ReadOnlyCheckoutError("checkout must remain clean during indexing")
    return ReadOnlyCheckoutResult(
        repo_path=repository,
        source_commit=actual_commit,
        graph=store.read(),
        artifact_hash=artifact_hash,
        manifest=store.read_manifest(),
    )
