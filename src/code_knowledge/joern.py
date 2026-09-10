"""Digest-pinned Docker Joern provider with an allowlisted query surface."""

from __future__ import annotations

import hashlib
import json
import re
import shutil
import subprocess
import tempfile
from collections.abc import Mapping, Sequence
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter
from typing import Any, Protocol, runtime_checkable

from execution_audit import DurableAuditJournal, ExecutionEnvelope

from .provider import IndexNotFoundError, SecurityProviderError, UnsupportedQueryError
from .git_runner import GitCommandRunner, SubprocessGitCommandRunner
from .security_contracts import (
    EvidenceBundle,
    IndexManifest,
    IndexRequest,
    SecurityEvidence,
    SecurityQuery,
    SourceSpan,
)
from .source_access import (
    SourceRootViolation,
    capture_source_snapshot,
    repository_identity,
)


JOERN_IMAGE_DIGEST = (
    "sha256:27ac49250d279ad9f47d2df9592ffc47a0b10edc2ad1058ad20b48554b18a0d4"
)
JOERN_IMAGE_REFERENCE = "ghcr.io/joernio/joern@" + JOERN_IMAGE_DIGEST
JOERN_PLATFORM = "linux/amd64"
C_SOURCE_EXTENSIONS = frozenset({".c", ".h"})
CPP_SOURCE_EXTENSIONS = frozenset({".cc", ".cpp", ".cxx", ".hh", ".hpp", ".hxx"})
SHARED_SOURCE_EXTENSIONS = frozenset({".inc"})
SOURCE_EXTENSIONS = C_SOURCE_EXTENSIONS | CPP_SOURCE_EXTENSIONS | SHARED_SOURCE_EXTENSIONS


def _extensions_for(languages: Sequence[str]) -> frozenset[str]:
    selected: set[str] = set()
    if "c" in languages:
        selected |= C_SOURCE_EXTENSIONS
    if "cpp" in languages:
        selected |= CPP_SOURCE_EXTENSIONS
        selected.add(".h")
    if selected:
        selected |= SHARED_SOURCE_EXTENSIONS
    return frozenset(selected)


@runtime_checkable
class JoernRunner(Protocol):
    image_reference: str
    image_digest: str

    def build_index(self, source_root: Path, cpg_path: Path) -> str:
        """Create a CPG at ``cpg_path`` and return the Joern version."""

    def run_query(self, cpg_path: Path, query: SecurityQuery) -> Sequence[Mapping[str, Any]]:
        """Execute one allowlisted query and return normalized raw rows."""


def _sha256_file(path: Path, *, max_bytes: int) -> str:
    try:
        size = path.stat().st_size
    except OSError as exc:
        raise SecurityProviderError("Joern CPG artifact is missing") from exc
    if not path.is_file() or size < 1:
        raise SecurityProviderError("Joern CPG artifact is missing or empty")
    if size > max_bytes:
        raise SecurityProviderError("Joern CPG artifact exceeds configured limit")
    digest = hashlib.sha256()
    with path.open("rb") as handle:
        while True:
            chunk = handle.read(1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
    return digest.hexdigest()


def _path_selected(path: str, request: IndexRequest) -> bool:
    candidate = Path(path)
    if candidate.suffix.lower() not in _extensions_for(request.languages):
        return False
    parts = candidate.as_posix()
    if request.include_paths and not any(
        parts == prefix or parts.startswith(prefix.rstrip("/") + "/")
        for prefix in request.include_paths
    ):
        return False
    if any(
        parts == prefix or parts.startswith(prefix.rstrip("/") + "/")
        for prefix in request.exclude_paths
    ):
        return False
    return True


def _copy_selected_source(snapshot: Any, destination: Path, request: IndexRequest) -> int:
    destination.mkdir(parents=True, exist_ok=False)
    copied = 0
    for entry in snapshot.entries:
        if not _path_selected(entry.path, request):
            continue
        output = destination / entry.path
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_bytes(
            snapshot.read_bytes(entry.path, max_file_bytes=request.max_source_bytes)
        )
        copied += 1
    if copied == 0:
        raise SecurityProviderError("Joern index request selected no C/C++ source files")
    return copied


def _git_text(runner: GitCommandRunner, command: tuple[str, ...], root: Path) -> str:
    try:
        value = runner.run(command, root)
    except Exception as exc:
        raise SecurityProviderError("git metadata query failed: {}".format(exc)) from exc
    if not isinstance(value, str):
        raise SecurityProviderError("git metadata query must return text")
    return value.strip()


class DockerJoernProvider:
    """Persist immutable Joern CPGs and translate controlled rows into evidence."""

    provider_name = "joern"

    def __init__(
        self,
        artifact_root: Path,
        *,
        runner: JoernRunner | None = None,
        git_runner: GitCommandRunner | None = None,
        max_artifact_bytes: int = 8 * 1024 * 1024 * 1024,
        max_query_output_bytes: int = 8 * 1024 * 1024,
    ) -> None:
        self.artifact_root = Path(artifact_root)
        self.runner = runner or SubprocessDockerJoernRunner()
        self.git_runner = git_runner or SubprocessGitCommandRunner()
        self.max_artifact_bytes = max_artifact_bytes
        self.max_query_output_bytes = max_query_output_bytes
        self._manifest_cache: dict[str, tuple[tuple[int, int, int, int], IndexManifest]] = {}
        for name, value in (
            ("max_artifact_bytes", max_artifact_bytes),
            ("max_query_output_bytes", max_query_output_bytes),
        ):
            if not isinstance(value, int) or isinstance(value, bool) or value < 1:
                raise ValueError("{} must be a positive integer".format(name))

    @property
    def provider_version(self) -> str:
        return "docker-pinned"

    def index(self, request: IndexRequest) -> IndexManifest:
        try:
            repository = Path(request.repository_root).resolve(strict=True)
            if not repository.is_dir():
                raise SecurityProviderError("repository_root must be a directory")
            commit = _git_text(self.git_runner, ("git", "rev-parse", "HEAD"), repository)
            if commit != request.expected_commit:
                raise SecurityProviderError("repository commit does not match expected_commit")
            if _git_text(self.git_runner, ("git", "status", "--porcelain"), repository):
                raise SecurityProviderError("repository checkout must be clean")
            snapshot = capture_source_snapshot(
                repository,
                max_file_bytes=request.max_source_bytes,
                max_visible_files=request.max_source_files,
                max_tree_bytes=request.max_source_bytes,
                max_directories=request.max_source_files,
                max_depth=128,
            )
            self.artifact_root.mkdir(parents=True, exist_ok=True)
            with tempfile.TemporaryDirectory(
                prefix="joern-index-", dir=str(self.artifact_root)
            ) as temporary:
                staging = Path(temporary)
                source_copy = staging / "source"
                selected_count = _copy_selected_source(snapshot, source_copy, request)
                cpg_path = staging / "output" / "cpg.bin"
                cpg_path.parent.mkdir(parents=True, exist_ok=False)
                version = str(self.runner.build_index(source_copy.resolve(), cpg_path.resolve())).strip()
                if not version:
                    raise SecurityProviderError("Joern runner returned an empty version")
                artifact_hash = _sha256_file(cpg_path, max_bytes=self.max_artifact_bytes)
                snapshot.verify_metadata()
                if _git_text(self.git_runner, ("git", "status", "--porcelain"), repository):
                    raise SecurityProviderError("repository checkout changed during Joern indexing")
                manifest = IndexManifest.create(
                    provider=self.provider_name,
                    provider_version=version,
                    repository_identity=repository_identity(repository),
                    source_commit=commit,
                    source_snapshot_hash=snapshot.content_hash,
                    artifact_hash=artifact_hash,
                    image_digest=self.runner.image_digest,
                    metadata={
                        "platform": JOERN_PLATFORM,
                        "languages": list(request.languages),
                        "include_paths": list(request.include_paths),
                        "exclude_paths": list(request.exclude_paths),
                        "selected_source_files": selected_count,
                    },
                )
                destination = self.artifact_root / manifest.index_id
                if destination.exists():
                    existing = self.manifest(manifest.index_id)
                    if existing != manifest:
                        raise SecurityProviderError("existing Joern index identity collision")
                    return existing
                destination.mkdir(parents=False, exist_ok=False)
                shutil.copyfile(cpg_path, destination / "cpg.bin")
                (destination / "manifest.json").write_text(
                    json.dumps(manifest.to_dict(), ensure_ascii=False, sort_keys=True, indent=2)
                    + "\n",
                    encoding="utf-8",
                )
                return manifest
        except SecurityProviderError:
            raise
        except (OSError, ValueError, SourceRootViolation) as exc:
            raise SecurityProviderError("Joern indexing failed: {}".format(exc)) from exc

    def manifest(self, index_id: str) -> IndexManifest:
        root = self.artifact_root / index_id
        path = root / "manifest.json"
        if not path.is_file():
            raise IndexNotFoundError("unknown Joern index: {}".format(index_id))
        cpg_path = root / "cpg.bin"
        try:
            before = path.stat(), cpg_path.stat()
            signature = (
                before[0].st_size,
                before[0].st_mtime_ns,
                before[1].st_size,
                before[1].st_mtime_ns,
            )
            cached = self._manifest_cache.get(index_id)
            if cached is not None and cached[0] == signature:
                return cached[1]
            manifest = IndexManifest.from_dict(json.loads(path.read_text(encoding="utf-8")))
        except (OSError, ValueError, KeyError, TypeError, json.JSONDecodeError) as exc:
            raise SecurityProviderError("Joern index manifest is invalid") from exc
        if manifest.index_id != index_id:
            raise SecurityProviderError("Joern index directory does not match manifest")
        if _sha256_file(cpg_path, max_bytes=self.max_artifact_bytes) != manifest.artifact_hash:
            raise SecurityProviderError("Joern CPG artifact hash mismatch")
        try:
            after = path.stat(), cpg_path.stat()
        except OSError as exc:
            raise SecurityProviderError("Joern index changed during validation") from exc
        after_signature = (
            after[0].st_size,
            after[0].st_mtime_ns,
            after[1].st_size,
            after[1].st_mtime_ns,
        )
        if signature != after_signature:
            raise SecurityProviderError("Joern index changed during validation")
        self._manifest_cache[index_id] = (after_signature, manifest)
        return manifest

    def query(self, query: SecurityQuery) -> EvidenceBundle:
        self._validate_query_arguments(query)
        manifest = self.manifest(query.index_id)
        cpg_path = (self.artifact_root / query.index_id / "cpg.bin").resolve()
        try:
            raw_rows = self.runner.run_query(cpg_path, query)
            if isinstance(raw_rows, (str, bytes)) or not isinstance(raw_rows, Sequence):
                raise SecurityProviderError("Joern query result must be a row sequence")
            serialized = json.dumps(raw_rows, ensure_ascii=False, allow_nan=False)
            if len(serialized.encode("utf-8")) > self.max_query_output_bytes:
                raise SecurityProviderError("Joern query output exceeds configured limit")
            converted = (
                self._row_to_evidence(row, query=query, manifest=manifest)
                for row in raw_rows
            )
            unique: list[SecurityEvidence] = []
            seen_ids: set[str] = set()
            for item in converted:
                if item.evidence_id not in seen_ids:
                    seen_ids.add(item.evidence_id)
                    unique.append(item)
            truncated = len(unique) > query.max_results
            evidence = tuple(unique[: query.max_results])
            return EvidenceBundle(query=query, evidence=evidence, truncated=truncated)
        except (IndexNotFoundError, SecurityProviderError):
            raise
        except Exception as exc:
            raise SecurityProviderError("Joern query failed: {}".format(exc)) from exc

    @staticmethod
    def _validate_query_arguments(query: SecurityQuery) -> None:
        schemas = {
            "find_symbols": ({"pattern"}, {"pattern", "path"}),
            "read_symbol": ({"symbol"}, {"symbol"}),
            "read_source_file": ({"path"}, {"path", "start_line", "end_line"}),
            "call_graph": ({"symbol"}, {"symbol", "direction"}),
            "control_flow": ({"symbol"}, {"symbol"}),
            "data_flow": (
                {"source", "sink"},
                {"source", "sink", "source_kind", "sink_kind"},
            ),
            "discover_sinks": ({"symbol"}, {"symbol"}),
        }
        if query.kind not in schemas:
            raise UnsupportedQueryError("unsupported Joern query kind: {}".format(query.kind))
        required, allowed = schemas[query.kind]
        if set(query.arguments) - allowed or not required.issubset(query.arguments):
            raise SecurityProviderError("invalid arguments for {} query".format(query.kind))
        for key, value in query.arguments.items():
            if not isinstance(value, str) or not value.strip() or len(value) > 512:
                raise SecurityProviderError("query argument {} must be bounded text".format(key))
        direction = query.arguments.get("direction", "forward")
        if direction not in {"forward", "reverse"}:
            raise SecurityProviderError("call_graph direction must be forward or reverse")
        for kind_key in ("source_kind", "sink_kind"):
            kind_value = query.arguments.get(kind_key, "call")
            if kind_value not in {"call", "method"}:
                raise SecurityProviderError(
                    "data_flow {} must be call or method".format(kind_key)
                )
        for line_key in ("start_line", "end_line"):
            line_value = query.arguments.get(line_key, "")
            if line_value and (
                not line_value.isdigit() or int(line_value) < 1 or int(line_value) > 10_000_000
            ):
                raise SecurityProviderError(
                    "read_source_file {} must be a positive line number".format(line_key)
                )

    @staticmethod
    def _row_to_evidence(
        row: Mapping[str, Any], *, query: SecurityQuery, manifest: IndexManifest
    ) -> SecurityEvidence:
        try:
            if not isinstance(row, Mapping):
                raise ValueError("row is not an object")
            data = row.get("data", {})
            if not isinstance(data, Mapping):
                raise ValueError("row data is not an object")
            summary = str(row["summary"])
            if not summary.strip() or len(summary) > 4096:
                raise ValueError("row summary is invalid")
            location = SourceSpan(
                path=str(row["path"]),
                start_line=int(row["start_line"]),
                end_line=int(row.get("end_line", row["start_line"])),
                symbol=str(row.get("symbol", "")),
            )
            return SecurityEvidence.create(
                index_id=query.index_id,
                query_id=query.query_id,
                kind=str(row["kind"]),
                summary=summary,
                locations=(location,),
                data=dict(data),
                provenance={
                    "provider": manifest.provider,
                    "provider_version": manifest.provider_version,
                    "source_commit": manifest.source_commit,
                    "source_snapshot_hash": manifest.source_snapshot_hash,
                    "artifact_hash": manifest.artifact_hash,
                    "image_digest": manifest.image_digest,
                },
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise SecurityProviderError("Joern query row is invalid: {}".format(exc)) from exc


class SubprocessDockerJoernRunner:
    """Execute only the fixed Joern parser and bundled controlled-query script."""

    image_reference = JOERN_IMAGE_REFERENCE
    image_digest = JOERN_IMAGE_DIGEST

    def __init__(
        self,
        *,
        docker_command: str = "docker",
        index_timeout_seconds: float = 1800,
        query_timeout_seconds: float = 300,
        memory: str = "8g",
        cpus: str = "4",
        index_jvm_max_heap_mb: int = 2048,
        audit_journal: DurableAuditJournal | None = None,
    ) -> None:
        if type(index_jvm_max_heap_mb) is not int or index_jvm_max_heap_mb < 256:
            raise ValueError("index_jvm_max_heap_mb must be an integer >= 256")
        self.docker_command = docker_command
        self.index_timeout_seconds = index_timeout_seconds
        self.query_timeout_seconds = query_timeout_seconds
        self.memory = memory
        self.cpus = cpus
        self.index_jvm_max_heap_mb = index_jvm_max_heap_mb
        self.audit_journal = audit_journal
        self.script_path = Path(__file__).with_name("joern_scripts") / "controlled_query.sc"

    @staticmethod
    def _mount(source: Path, destination: str, *, readonly: bool) -> str:
        resolved = str(source.resolve())
        if "," in resolved:
            raise SecurityProviderError("Docker bind mount path cannot contain a comma")
        suffix = ",readonly" if readonly else ""
        return "type=bind,src={},dst={}{}".format(resolved, destination, suffix)

    def _base_command(self) -> list[str]:
        return [
            self.docker_command,
            "run",
            "--rm",
            "--platform",
            JOERN_PLATFORM,
            "--network",
            "none",
            "--read-only",
            "--cap-drop",
            "ALL",
            "--security-opt",
            "no-new-privileges",
            "--pids-limit",
            "512",
            "--memory",
            self.memory,
            "--cpus",
            self.cpus,
            "--tmpfs",
            "/tmp:rw,exec,nosuid,size=1g",
            "--tmpfs",
            "/root:rw,nosuid,size=1g",
            "--tmpfs",
            "/app/workspace:rw,nosuid,size=2g",
        ]

    def index_command(self, source_root: Path, cpg_path: Path) -> tuple[str, ...]:
        return tuple(
            [
                *self._base_command(),
                "--mount",
                self._mount(source_root, "/workspace", readonly=True),
                "--mount",
                self._mount(cpg_path.parent, "/output", readonly=False),
                self.image_reference,
                "joern-parse",
                "/workspace",
                "--language",
                "C",
                "--output",
                "/output/cpg.bin",
                "--frontend-args",
                f"-J-Xmx{self.index_jvm_max_heap_mb}m",
                "--enable-file-content",
            ]
        )

    def build_index(self, source_root: Path, cpg_path: Path) -> str:
        cpg_path.parent.mkdir(parents=True, exist_ok=True)
        self._run(
            self.index_command(source_root, cpg_path),
            self.index_timeout_seconds,
            operation="joern.index",
        )
        _sha256_file(cpg_path, max_bytes=8 * 1024 * 1024 * 1024)
        version = self._run(
            (
                *self._base_command(),
                self.image_reference,
                "joern",
                "--version",
            ),
            60,
            operation="joern.version",
        ).strip()
        match = re.search(r"Version:\s*([0-9]+(?:\.[0-9]+)+)", version)
        return match.group(1) if match else "digest-{}".format(self.image_digest[7:19])

    def run_query(self, cpg_path: Path, query: SecurityQuery) -> Sequence[Mapping[str, Any]]:
        if not self.script_path.is_file():
            raise SecurityProviderError("controlled Joern query script is missing")
        with tempfile.TemporaryDirectory(prefix="joern-query-") as temporary:
            output_root = Path(temporary)
            output_path = output_root / "results.json"
            arguments = {
                "kind": query.kind,
                "pattern": str(query.arguments.get("pattern", "")),
                "pathFilter": str(query.arguments.get("path", "")),
                "symbol": str(query.arguments.get("symbol", "")),
                "direction": str(query.arguments.get("direction", "forward")),
                "sourcePattern": str(query.arguments.get("source", "")),
                "sinkPattern": str(query.arguments.get("sink", "")),
                "sourceKind": str(query.arguments.get("source_kind", "call")),
                "sinkKind": str(query.arguments.get("sink_kind", "call")),
                "startLine": str(query.arguments.get("start_line", "")),
                "endLine": str(query.arguments.get("end_line", "")),
                "maxResults": str(query.max_results + 1),
                "maxDepth": str(query.max_depth),
            }
            command = [
                *self._base_command(),
                "--mount",
                self._mount(cpg_path.parent, "/index", readonly=True),
                "--mount",
                self._mount(self.script_path.parent, "/scripts", readonly=True),
                "--mount",
                self._mount(output_root, "/output", readonly=False),
                self.image_reference,
                "joern",
                "--script",
                "/scripts/controlled_query.sc",
                "--param",
                "cpgFile=/index/cpg.bin",
                "--param",
                "outFile=/output/results.json",
            ]
            for key, value in arguments.items():
                command.extend(("--param", "{}={}".format(key, value)))
            self._run(
                tuple(command),
                self.query_timeout_seconds,
                operation="joern.query",
            )
            try:
                payload = json.loads(output_path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError) as exc:
                raise SecurityProviderError("Joern query did not produce valid JSON") from exc
            if not isinstance(payload, list) or not all(isinstance(row, Mapping) for row in payload):
                raise SecurityProviderError("Joern query JSON must be a list of rows")
            return payload

    def _run(
        self,
        command: Sequence[str],
        timeout_seconds: float,
        *,
        operation: str,
    ) -> str:
        started_at = datetime.now(timezone.utc).isoformat()
        started = perf_counter()
        command_input = {"argv": list(command), "timeout_seconds": timeout_seconds}
        metadata = {
            "runtime": "docker",
            "image_digest": self.image_digest,
            "platform": JOERN_PLATFORM,
        }
        if self.audit_journal is not None:
            self.audit_journal.append(
                "external.command.started",
                {"operation": operation},
                envelope=ExecutionEnvelope.create(
                    component="external_command",
                    operation=operation,
                    status="started",
                    input_value=command_input,
                    started_at=started_at,
                    metadata=metadata,
                ),
            )
        try:
            completed = subprocess.run(
                list(command),
                check=False,
                capture_output=True,
                timeout=timeout_seconds,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            if self.audit_journal is not None:
                self.audit_journal.append(
                    "external.command.failed",
                    {"operation": operation},
                    envelope=ExecutionEnvelope.create(
                        component="external_command",
                        operation=operation,
                        status="error",
                        input_value=command_input,
                        output_value=None,
                        error=exc,
                        started_at=started_at,
                        ended_at=datetime.now(timezone.utc).isoformat(),
                        duration_ms=round((perf_counter() - started) * 1000, 3),
                        metadata=metadata,
                    ),
                )
            raise SecurityProviderError("Docker Joern command failed: {}".format(exc)) from exc
        stdout = completed.stdout[: 8 * 1024 * 1024]
        stderr = completed.stderr[: 8 * 1024 * 1024]
        decoded_stdout = stdout.decode("utf-8", errors="replace")
        decoded_stderr = stderr.decode("utf-8", errors="replace")
        output = {
            "returncode": completed.returncode,
            "stdout": decoded_stdout,
            "stderr": decoded_stderr,
        }
        if completed.returncode:
            detail = decoded_stderr.strip()
            if self.audit_journal is not None:
                self.audit_journal.append(
                    "external.command.failed",
                    {"operation": operation, "returncode": completed.returncode},
                    envelope=ExecutionEnvelope.create(
                        component="external_command",
                        operation=operation,
                        status="error",
                        input_value=command_input,
                        output_value=output,
                        error={"type": "NonZeroExit", "message": detail or "non-zero exit"},
                        started_at=started_at,
                        ended_at=datetime.now(timezone.utc).isoformat(),
                        duration_ms=round((perf_counter() - started) * 1000, 3),
                        metadata=metadata,
                    ),
                )
            raise SecurityProviderError(
                "Docker Joern command failed: {}".format(
                    detail or "exit {}".format(completed.returncode)
                )
            )
        if self.audit_journal is not None:
            self.audit_journal.append(
                "external.command.completed",
                {"operation": operation, "returncode": completed.returncode},
                envelope=ExecutionEnvelope.create(
                    component="external_command",
                    operation=operation,
                    status="ok",
                    input_value=command_input,
                    output_value=output,
                    started_at=started_at,
                    ended_at=datetime.now(timezone.utc).isoformat(),
                    duration_ms=round((perf_counter() - started) * 1000, 3),
                    metadata=metadata,
                ),
            )
        return decoded_stdout
