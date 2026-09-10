from __future__ import annotations

import hashlib
from pathlib import Path

import pytest

from code_knowledge.joern import (
    JOERN_IMAGE_DIGEST,
    JOERN_IMAGE_REFERENCE,
    DockerJoernProvider,
    SubprocessDockerJoernRunner,
)
from code_knowledge.provider import IndexNotFoundError, SecurityProviderError
from code_knowledge.security_contracts import IndexRequest, SecurityQuery


class FakeGitRunner:
    def __init__(self, commit: str, status: str = "") -> None:
        self.commit = commit
        self.status = status
        self.calls: list[tuple[tuple[str, ...], Path]] = []

    def run(self, command: tuple[str, ...], cwd: Path) -> str:
        self.calls.append((tuple(command), Path(cwd)))
        if tuple(command) == ("git", "rev-parse", "HEAD"):
            return self.commit + "\n"
        if tuple(command) == ("git", "status", "--porcelain"):
            return self.status
        raise AssertionError("unexpected git command: {}".format(command))


class FakeJoernRunner:
    image_reference = JOERN_IMAGE_REFERENCE
    image_digest = JOERN_IMAGE_DIGEST

    def __init__(self) -> None:
        self.index_calls: list[tuple[Path, Path]] = []
        self.query_calls: list[tuple[Path, SecurityQuery]] = []
        self.rows: list[dict] = []

    def build_index(self, source_root: Path, cpg_path: Path) -> str:
        self.index_calls.append((Path(source_root), Path(cpg_path)))
        cpg_path.parent.mkdir(parents=True, exist_ok=True)
        cpg_path.write_bytes(b"deterministic-cpg")
        return "4.0-test"

    def run_query(self, cpg_path: Path, query: SecurityQuery) -> list[dict]:
        self.query_calls.append((Path(cpg_path), query))
        return list(self.rows)


def _repository(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    (root / "services").mkdir(parents=True)
    (root / "services" / "stub.cpp").write_text(
        "int OnRemoteRequest() { return HandlePinAuth(); }\n",
        encoding="utf-8",
    )
    return root


def test_joern_image_is_pinned_to_linux_amd64_manifest_digest() -> None:
    assert JOERN_IMAGE_DIGEST == (
        "sha256:27ac49250d279ad9f47d2df9592ffc47a0b10edc2ad1058ad20b48554b18a0d4"
    )
    assert JOERN_IMAGE_REFERENCE == "ghcr.io/joernio/joern@" + JOERN_IMAGE_DIGEST


def test_docker_commands_are_non_interactive_networkless_and_read_only(tmp_path: Path) -> None:
    runner = SubprocessDockerJoernRunner(index_jvm_max_heap_mb=6144)
    source = _repository(tmp_path).resolve()
    cpg_path = (tmp_path / "index" / "cpg.bin").resolve()

    command = runner.index_command(source, cpg_path)

    assert command[:3] == ("docker", "run", "--rm")
    assert ("--platform", "linux/amd64") == command[3:5]
    assert "--network" in command and "none" in command
    assert "--read-only" in command
    assert ("--cap-drop", "ALL") in tuple(zip(command, command[1:]))
    assert ("--security-opt", "no-new-privileges") in tuple(zip(command, command[1:]))
    assert JOERN_IMAGE_REFERENCE in command
    assert "joern-parse" in command
    frontend_args = command.index("--frontend-args")
    assert command[frontend_args + 1 : frontend_args + 3] == (
        "-J-Xmx6144m",
        "--enable-file-content",
    )
    assert str(source) not in command[-5:]
    source_mount = next(value for value in command if "dst=/workspace" in value)
    assert source_mount.endswith(",readonly")


def test_joern_index_heap_rejects_invalid_values() -> None:
    with pytest.raises(ValueError, match="index_jvm_max_heap_mb"):
        SubprocessDockerJoernRunner(index_jvm_max_heap_mb=0)


def test_provider_indexes_clean_commit_and_persists_immutable_manifest(tmp_path: Path) -> None:
    repository = _repository(tmp_path)
    source_before = (repository / "services" / "stub.cpp").read_bytes()
    commit = "a" * 40
    runner = FakeJoernRunner()
    git = FakeGitRunner(commit)
    provider = DockerJoernProvider(
        artifact_root=tmp_path / "artifacts",
        runner=runner,
        git_runner=git,
    )

    manifest = provider.index(
        IndexRequest(
            repository_root=str(repository),
            expected_commit=commit,
            include_paths=("services",),
        )
    )

    assert manifest.provider == "joern"
    assert manifest.provider_version == "4.0-test"
    assert manifest.image_digest == JOERN_IMAGE_DIGEST
    assert manifest.artifact_hash == hashlib.sha256(b"deterministic-cpg").hexdigest()
    assert provider.manifest(manifest.index_id) == manifest
    assert (repository / "services" / "stub.cpp").read_bytes() == source_before
    assert [call[0] for call in git.calls] == [
        ("git", "rev-parse", "HEAD"),
        ("git", "status", "--porcelain"),
        ("git", "status", "--porcelain"),
    ]


@pytest.mark.parametrize(
    ("commit", "status", "message"),
    [("b" * 40, "", "commit"), ("a" * 40, " M services/stub.cpp\n", "clean")],
)
def test_provider_rejects_wrong_or_dirty_checkout(
    tmp_path: Path, commit: str, status: str, message: str
) -> None:
    provider = DockerJoernProvider(
        artifact_root=tmp_path / "artifacts",
        runner=FakeJoernRunner(),
        git_runner=FakeGitRunner(commit, status),
    )

    with pytest.raises(SecurityProviderError, match=message):
        provider.index(
            IndexRequest(
                repository_root=str(_repository(tmp_path)),
                expected_commit="a" * 40,
            )
        )


def test_controlled_query_returns_bounded_content_addressed_evidence(tmp_path: Path) -> None:
    commit = "a" * 40
    runner = FakeJoernRunner()
    provider = DockerJoernProvider(
        artifact_root=tmp_path / "artifacts",
        runner=runner,
        git_runner=FakeGitRunner(commit),
    )
    manifest = provider.index(
        IndexRequest(repository_root=str(_repository(tmp_path)), expected_commit=commit)
    )
    runner.rows = [
        {
            "kind": "method",
            "summary": "PinAuthStub::OnRemoteRequest",
            "path": "services/stub.cpp",
            "start_line": 1,
            "end_line": 1,
            "symbol": "PinAuthStub::OnRemoteRequest",
            "data": {"full_name": "PinAuthStub::OnRemoteRequest"},
        },
        {
            "kind": "method",
            "summary": "second overload",
            "path": "services/stub.cpp",
            "start_line": 1,
            "end_line": 1,
            "symbol": "OnRemoteRequest",
            "data": {},
        },
    ]
    query = SecurityQuery.create(
        index_id=manifest.index_id,
        kind="find_symbols",
        arguments={"pattern": "OnRemoteRequest"},
        max_results=1,
    )

    bundle = provider.query(query)

    assert bundle.truncated is True
    assert len(bundle.evidence) == 1
    evidence = bundle.evidence[0]
    assert evidence.evidence_id.startswith("ev_")
    assert evidence.locations[0].path == "services/stub.cpp"
    assert evidence.provenance["source_commit"] == commit
    assert evidence.provenance["image_digest"] == JOERN_IMAGE_DIGEST
    assert runner.query_calls[0][1] == query


def test_provider_accepts_new_query_kinds_and_validates_arguments(tmp_path: Path) -> None:
    runner = FakeJoernRunner()
    provider = DockerJoernProvider(
        artifact_root=tmp_path / "artifacts",
        runner=runner,
        git_runner=FakeGitRunner("a" * 40),
    )
    manifest = provider.index(
        IndexRequest(
            repository_root=str(_repository(tmp_path)),
            expected_commit="a" * 40,
        )
    )

    discover = SecurityQuery.create(
        index_id=manifest.index_id,
        kind="discover_sinks",
        arguments={"symbol": "OnRemoteRequest"},
    )
    assert provider.query(discover).evidence == ()

    source_file = SecurityQuery.create(
        index_id=manifest.index_id,
        kind="read_source_file",
        arguments={"path": "services/stub.cpp", "start_line": "1", "end_line": "5"},
    )
    assert provider.query(source_file).evidence == ()

    method_flow = SecurityQuery.create(
        index_id=manifest.index_id,
        kind="data_flow",
        arguments={
            "source": "OnRemoteRequest",
            "sink": "strcpy",
            "source_kind": "method",
            "sink_kind": "call",
        },
    )
    assert provider.query(method_flow).evidence == ()

    bad_kind = SecurityQuery.create(
        index_id=manifest.index_id,
        kind="data_flow",
        arguments={"source": "a", "sink": "b", "source_kind": "regex"},
    )
    with pytest.raises(SecurityProviderError, match="source_kind"):
        provider.query(bad_kind)

    bad_line = SecurityQuery.create(
        index_id=manifest.index_id,
        kind="read_source_file",
        arguments={"path": "services/stub.cpp", "start_line": "abc"},
    )
    with pytest.raises(SecurityProviderError, match="start_line"):
        provider.query(bad_line)


def test_provider_rejects_unknown_index_and_malformed_joern_rows(tmp_path: Path) -> None:
    runner = FakeJoernRunner()
    provider = DockerJoernProvider(
        artifact_root=tmp_path / "artifacts",
        runner=runner,
        git_runner=FakeGitRunner("a" * 40),
    )
    unknown = SecurityQuery.create(
        index_id="idx_" + "0" * 64,
        kind="find_symbols",
        arguments={"pattern": "OnRemoteRequest"},
    )
    with pytest.raises(IndexNotFoundError):
        provider.query(unknown)

    manifest = provider.index(
        IndexRequest(
            repository_root=str(_repository(tmp_path)),
            expected_commit="a" * 40,
        )
    )
    runner.rows = [{"kind": "method", "summary": "bad", "path": "../secret.cpp"}]
    query = SecurityQuery.create(
        index_id=manifest.index_id,
        kind="find_symbols",
        arguments={"pattern": "bad"},
    )
    with pytest.raises(SecurityProviderError, match="row"):
        provider.query(query)


def test_index_copies_only_selected_c_or_cpp_files(tmp_path: Path) -> None:
    root = tmp_path / "repo"
    (root / "src").mkdir(parents=True)
    (root / "src" / "only.c").write_text("int a(void) { return 0; }\n", encoding="utf-8")
    (root / "src" / "only.cpp").write_text("int b() { return 0; }\n", encoding="utf-8")
    commit = "a" * 40
    copied: list[str] = []

    class RecordingRunner(FakeJoernRunner):
        def build_index(self, source_root: Path, cpg_path: Path) -> str:
            copied.extend(
                path.relative_to(source_root).as_posix()
                for path in source_root.rglob("*")
                if path.is_file()
            )
            return super().build_index(source_root, cpg_path)

    provider = DockerJoernProvider(
        artifact_root=tmp_path / "artifacts",
        runner=RecordingRunner(),
        git_runner=FakeGitRunner(commit),
    )

    provider.index(
        IndexRequest(
            repository_root=str(root),
            expected_commit=commit,
            languages=("c",),
        )
    )

    assert copied == ["src/only.c"]
