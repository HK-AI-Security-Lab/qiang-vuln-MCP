"""Read-only, dependency-injected OpenAnt analyzer adapter."""

from __future__ import annotations

import json
import subprocess
import threading
import time
from collections import deque
from pathlib import Path
from typing import Any, Callable, Mapping, Protocol, Sequence, runtime_checkable

from .contracts import CallEdge, CodeEntity, CodeGraph, code_graph_from_iterables
from .source_access import (
    SourceBudgetExceeded,
    SourceSnapshotMismatch,
    SourceRootViolation,
    capture_source_snapshot,
    read_source_file,
    repository_identity as source_repository_identity,
    resolve_source_path,
    source_snapshot_hash as compute_source_snapshot_hash,
)


class ProviderError(RuntimeError):
    """Static provider failed; callers must not select a historical fallback."""


@runtime_checkable
class OpenAntRunner(Protocol):
    """The only boundary between this adapter and a parser implementation."""

    def run(self, repository_root: Path) -> Mapping[str, Any]:
        """Return one analyzer_output.json-compatible mapping."""


class SubprocessOpenAntRunner:
    """External-command runner with portable timeout and workspace monitoring."""

    def __init__(
        self,
        command: Sequence[str],
        *,
        timeout_seconds: float = 120.0,
        max_stdout_bytes: int = 1 * 1024 * 1024,
        max_stderr_bytes: int = 1 * 1024 * 1024,
        workspace_poll_interval_seconds: float = 0.1,
        max_workspace_file_bytes: int = 1 * 1024 * 1024,
        max_workspace_files: int = 10_000,
        max_workspace_tree_bytes: int = 64 * 1024 * 1024,
        max_workspace_directories: int = 10_000,
        max_workspace_depth: int = 64,
    ) -> None:
        if not command or any(not isinstance(part, str) or not part for part in command):
            raise ValueError("an explicit non-empty OpenAnt command is required")
        if not isinstance(timeout_seconds, (int, float)) or timeout_seconds <= 0:
            raise ValueError("timeout_seconds must be positive")
        if (
            not isinstance(workspace_poll_interval_seconds, (int, float))
            or workspace_poll_interval_seconds <= 0
        ):
            raise ValueError("workspace_poll_interval_seconds must be positive")
        for field_name, value in {
            "max_stdout_bytes": max_stdout_bytes,
            "max_stderr_bytes": max_stderr_bytes,
            "max_workspace_file_bytes": max_workspace_file_bytes,
            "max_workspace_files": max_workspace_files,
            "max_workspace_tree_bytes": max_workspace_tree_bytes,
            "max_workspace_directories": max_workspace_directories,
            "max_workspace_depth": max_workspace_depth,
        }.items():
            if not isinstance(value, int) or isinstance(value, bool) or value < 1:
                raise ValueError("{} must be a positive integer".format(field_name))
        self.command = tuple(command)
        self.timeout_seconds = timeout_seconds
        self.max_stdout_bytes = max_stdout_bytes
        self.max_stderr_bytes = max_stderr_bytes
        self.workspace_poll_interval_seconds = float(workspace_poll_interval_seconds)
        self.max_workspace_file_bytes = max_workspace_file_bytes
        self.max_workspace_files = max_workspace_files
        self.max_workspace_tree_bytes = max_workspace_tree_bytes
        self.max_workspace_directories = max_workspace_directories
        self.max_workspace_depth = max_workspace_depth

    @staticmethod
    def _bounded_output(
        process: subprocess.Popen[bytes],
        *,
        timeout_seconds: float,
        max_stdout_bytes: int,
        max_stderr_bytes: int,
        poll_interval_seconds: float,
        monitor_workspace: Callable[[], None] | None,
    ) -> tuple[bytes, bytes, str | None, bool, bool]:
        """Drain pipes and periodically bound workspaces; no portable OS quota exists."""
        captured = {"stdout": bytearray(), "stderr": bytearray()}
        limits = {"stdout": max_stdout_bytes, "stderr": max_stderr_bytes}
        overflow: list[str] = []
        workspace_exceeded = False
        timed_out = False
        lock = threading.Lock()

        def consume(name: str, stream: Any) -> None:
            while True:
                chunk = stream.read(8192)
                if not chunk:
                    return
                with lock:
                    if len(captured[name]) + len(chunk) > limits[name]:
                        if not overflow:
                            overflow.append(name)
                            process.kill()
                        return
                    captured[name].extend(chunk)

        stdout_thread = threading.Thread(target=consume, args=("stdout", process.stdout), daemon=True)
        stderr_thread = threading.Thread(target=consume, args=("stderr", process.stderr), daemon=True)
        stdout_thread.start()
        stderr_thread.start()
        try:
            deadline = time.monotonic() + timeout_seconds
            while process.poll() is None:
                if monitor_workspace is not None:
                    try:
                        monitor_workspace()
                    except (SourceBudgetExceeded, SourceRootViolation, SourceSnapshotMismatch):
                        workspace_exceeded = True
                        process.kill()
                        break
                if time.monotonic() >= deadline:
                    timed_out = True
                    process.kill()
                    break
                time.sleep(min(poll_interval_seconds, max(0.0, deadline - time.monotonic())))
            process.wait()
        finally:
            stdout_thread.join()
            stderr_thread.join()
        return (
            bytes(captured["stdout"]),
            bytes(captured["stderr"]),
            overflow[0] if overflow else None,
            timed_out,
            workspace_exceeded,
        )

    def _monitor_workspace(self, source_root: Path, output_root: Path) -> None:
        for root in (source_root, output_root):
            capture_source_snapshot(
                root,
                max_file_bytes=self.max_workspace_file_bytes,
                max_visible_files=self.max_workspace_files,
                max_tree_bytes=self.max_workspace_tree_bytes,
                max_directories=self.max_workspace_directories,
                max_depth=self.max_workspace_depth,
            )

    def run(
        self, repository_root: Path, output_root: Path | None = None
    ) -> Mapping[str, Any]:
        try:
            process = subprocess.Popen(
                [*self.command, str(repository_root), *(() if output_root is None else (str(output_root),))],
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            stdout, stderr, overflow, timed_out, workspace_exceeded = self._bounded_output(
                process,
                timeout_seconds=self.timeout_seconds,
                max_stdout_bytes=self.max_stdout_bytes,
                max_stderr_bytes=self.max_stderr_bytes,
                poll_interval_seconds=self.workspace_poll_interval_seconds,
                monitor_workspace=(
                    None
                    if output_root is None
                    else lambda: self._monitor_workspace(Path(repository_root), output_root)
                ),
            )
        except OSError as exc:
            raise ProviderError("OpenAnt subprocess failed: {}".format(exc)) from exc
        if timed_out:
            raise ProviderError("OpenAnt subprocess timed out")
        if workspace_exceeded:
            raise ProviderError("OpenAnt subprocess workspace exceeds configured limit")
        if overflow is not None:
            raise ProviderError("OpenAnt subprocess {} exceeds configured limit".format(overflow))
        if process.returncode:
            detail = stderr.decode("utf-8", errors="replace").strip() or "exit {}".format(
                process.returncode
            )
            raise ProviderError("OpenAnt subprocess failed: {}".format(detail))
        try:
            payload = json.loads(stdout.decode("utf-8"))
        except json.JSONDecodeError as exc:
            raise ProviderError("OpenAnt subprocess returned invalid JSON") from exc
        if not isinstance(payload, Mapping):
            raise ProviderError("OpenAnt subprocess must return a JSON object")
        return payload


def _first(value: Mapping[str, Any], *names: str, default: Any = None) -> Any:
    for name in names:
        if name in value and value[name] is not None:
            return value[name]
    return default


def _required(value: Any, name: str) -> str:
    text = str(value or "").strip()
    if not text:
        raise ProviderError("OpenAnt artifact is missing {}".format(name))
    return text


def _function_rows(payload: Mapping[str, Any]) -> list[Mapping[str, Any]]:
    functions = _first(payload, "functions", "function_list")
    if isinstance(functions, list):
        if not all(isinstance(row, Mapping) for row in functions):
            raise ProviderError("OpenAnt function entry must be an object")
        return list(functions)
    if isinstance(functions, Mapping):
        rows: list[Mapping[str, Any]] = []
        for function_id, row in functions.items():
            if not isinstance(row, Mapping):
                raise ProviderError("OpenAnt function entry must be an object")
            rows.append({**row, "id": _first(row, "id", default=function_id)})
        return rows
    raise ProviderError("OpenAnt artifact is missing functions")


def _edge_rows(value: Any, *, reverse: bool) -> list[tuple[str, str, str]]:
    """Return canonical caller -> callee tuples from common graph representations."""

    if value is None:
        return []
    output: list[tuple[str, str, str]] = []
    if isinstance(value, list):
        for row in value:
            if not isinstance(row, Mapping):
                raise ProviderError("OpenAnt call graph entry must be an object")
            source = _required(_first(row, "source_id", "source", "caller", "from"), "call source")
            target = _required(_first(row, "target_id", "target", "callee", "to"), "call target")
            kind = str(_first(row, "edge_type", "type", "kind", default="direct"))
            output.append((target, source, kind) if reverse else (source, target, kind))
        return output
    if not isinstance(value, Mapping):
        raise ProviderError("OpenAnt call graph must be an object or list")
    for node, linked in value.items():
        for row in linked if isinstance(linked, list) else [linked]:
            if isinstance(row, str):
                adjacent, kind = row, "direct"
            elif isinstance(row, Mapping):
                adjacent = _required(
                    _first(
                        row,
                        "target_id",
                        "target",
                        "callee",
                        "source_id",
                        "source",
                        "caller",
                        "id",
                        "function_id",
                    ),
                    "linked function id",
                )
                kind = str(_first(row, "edge_type", "type", "kind", default="direct"))
            else:
                raise ProviderError("OpenAnt graph adjacency entry is invalid")
            output.append((adjacent, str(node), kind) if reverse else (str(node), adjacent, kind))
    return output


def _reachable(entry_points: set[str], edges: list[CallEdge]) -> set[str]:
    adjacency: dict[str, list[str]] = {}
    for edge in edges:
        adjacency.setdefault(edge.source_id, []).append(edge.target_id)
    result = set(entry_points)
    queue = deque(sorted(entry_points))
    while queue:
        for target in sorted(adjacency.get(queue.popleft(), [])):
            if target not in result:
                result.add(target)
                queue.append(target)
    return result


class OpenAntAdapter:
    """Normalize a provider artifact without importing OpenAnt itself."""

    def __init__(self, runner: OpenAntRunner) -> None:
        if runner is None:
            raise ValueError("OpenAntAdapter requires an injected runner")
        self.runner = runner

    def index_repository(
        self,
        repository_root: Path,
        *,
        source_commit: str | None = None,
        repository_identity: str | None = None,
        source_snapshot_hash: str | None = None,
    ) -> CodeGraph:
        try:
            payload = self.runner.run(Path(repository_root))
        except ProviderError:
            raise
        except Exception as exc:
            raise ProviderError("OpenAnt runner failed: {}".format(exc)) from exc
        return self.normalize(
            payload,
            repository_root=Path(repository_root),
            source_commit=source_commit,
            repository_identity=repository_identity,
            source_snapshot_hash=source_snapshot_hash,
        )

    def normalize(
        self,
        analyzer_output: Mapping[str, Any],
        *,
        repository_root: Path,
        source_commit: str | None = None,
        repository_identity: str | None = None,
        source_snapshot_hash: str | None = None,
    ) -> CodeGraph:
        try:
            return self._normalize(
                analyzer_output,
                repository_root,
                source_commit,
                repository_identity,
                source_snapshot_hash,
            )
        except ProviderError:
            raise
        except (KeyError, TypeError, ValueError, OSError, SourceRootViolation) as exc:
            raise ProviderError("OpenAnt artifact cannot be normalized: {}".format(exc)) from exc

    def _normalize(
        self,
        analyzer_output: Mapping[str, Any],
        repository_root: Path,
        source_commit: str | None,
        repository_identity: str | None,
        source_snapshot_hash: str | None,
    ) -> CodeGraph:
        if not isinstance(analyzer_output, Mapping):
            raise ProviderError("OpenAnt artifact must be a JSON object")
        root = Path(repository_root).resolve(strict=True)
        commit = _required(
            source_commit
            or _first(analyzer_output, "source_commit", "sourceCommit", "commit", "revision"),
            "source_commit",
        )
        provider_version = str(
            _first(analyzer_output, "provider_version", "providerVersion", "schema_version", default="")
        )
        entry_points = {
            str(item)
            for item in (_first(analyzer_output, "entry_points", "entryPoints", default=[]) or [])
            if str(item)
        }
        explicit_reachable = {
            str(item)
            for item in (
                _first(
                    analyzer_output,
                    "reachable_entity_ids",
                    "reachable_functions",
                    "reachableFunctions",
                    default=[],
                )
                or []
            )
            if str(item)
        }

        entities: list[CodeEntity] = []
        for row in _function_rows(analyzer_output):
            entity_id = _required(
                _first(row, "id", "function_id", "functionId", "entity_id"), "function id"
            )
            symbol = _required(
                _first(row, "symbol", "name", "function_name", "functionName", default=entity_id),
                "function symbol",
            )
            path = self._relative_path(
                root,
                _required(_first(row, "file_path", "filePath", "path", "file"), "function path"),
            )
            raw_start = _first(row, "start_line", "startLine", "line_start", default=0)
            raw_end = _first(row, "end_line", "endLine", "line_end", default=raw_start)
            if (
                not isinstance(raw_start, int)
                or isinstance(raw_start, bool)
                or not isinstance(raw_end, int)
                or isinstance(raw_end, bool)
            ):
                raise ProviderError("function source range must use integer line numbers")
            start_line = raw_start
            end_line = raw_end
            if start_line < 1 or end_line < start_line:
                raise ProviderError("function source range is invalid")
            source_lines = read_source_file(root, path).splitlines(keepends=True)
            selected_lines = source_lines[start_line - 1 : end_line]
            if end_line > len(source_lines) or not selected_lines or not any(
                line.strip() for line in selected_lines
            ):
                raise ProviderError("function source range is outside non-empty source")
            confined_source = "".join(selected_lines)
            if confined_source.endswith("\r\n"):
                confined_source = confined_source[:-2]
            elif confined_source.endswith(("\r", "\n")):
                confined_source = confined_source[:-1]
            supplied_source = _first(row, "source", "source_code", "sourceCode", "code")
            if supplied_source is not None:
                if not isinstance(supplied_source, str):
                    raise ProviderError("function source must be text")
                if self._canonical_newlines(supplied_source) != self._canonical_newlines(
                    confined_source
                ):
                    raise ProviderError(
                        "analyzer supplied function source does not match confined source"
                    )
            source = confined_source
            is_entry = bool(_first(row, "is_entry_point", "isEntryPoint", "entry_point", default=False))
            reachable = _first(row, "reachable_from_entry", "reachableFromEntry", "reachable")
            if is_entry:
                entry_points.add(entity_id)
            if reachable is True:
                explicit_reachable.add(entity_id)
            entities.append(
                CodeEntity(
                    entity_id=entity_id,
                    language=str(_first(row, "language", "lang", default="c++")),
                    repository=root.name,
                    source_commit=commit,
                    path=path,
                    start_line=start_line,
                    end_line=end_line,
                    symbol=symbol,
                    signature=str(_first(row, "signature", "qualified_name", default=symbol)),
                    source=source,
                    provenance={
                        "provider": "openant",
                        "provider_version": provider_version,
                        "source_commit": commit,
                    },
                    metadata={
                        "is_entry_point": is_entry,
                        "reachable_from_entry": bool(reachable),
                    },
                )
            )
        known = {entity.entity_id for entity in entities}
        if not known:
            raise ProviderError("OpenAnt artifact contains no functions")
        if not entry_points.issubset(known):
            raise ProviderError("OpenAnt entry_points reference an unknown function")

        raw_edges = _edge_rows(_first(analyzer_output, "call_graph", "callGraph"), reverse=False)
        raw_edges.extend(
            _edge_rows(
                _first(analyzer_output, "reverse_call_graph", "reverseCallGraph"), reverse=True
            )
        )
        edges: list[CallEdge] = []
        edge_keys: set[tuple[str, str, str]] = set()
        for source_id, target_id, edge_type in raw_edges:
            if source_id not in known or target_id not in known:
                raise ProviderError("OpenAnt call graph references an unknown function")
            key = (source_id, target_id, edge_type)
            if key not in edge_keys:
                edge_keys.add(key)
                edges.append(
                    CallEdge(
                        source_id=source_id,
                        target_id=target_id,
                        edge_type=edge_type,
                        provenance={
                            "provider": "openant",
                            "provider_version": provider_version,
                            "source_commit": commit,
                        },
                    )
                )
        edges.sort(key=lambda edge: (edge.source_id, edge.target_id, edge.edge_type))
        reachable_ids = _reachable(entry_points, edges) | explicit_reachable
        entities = [
            CodeEntity(
                **{
                    **entity.to_dict(),
                    "metadata": {
                        **entity.metadata,
                        "is_entry_point": entity.entity_id in entry_points,
                        "reachable_from_entry": entity.entity_id in reachable_ids,
                    },
                }
            )
            for entity in entities
        ]
        return code_graph_from_iterables(
            repository=root.name,
            source_commit=commit,
            provider="openant",
            provider_version=provider_version,
            entities=entities,
            edges=edges,
            entry_points=sorted(entry_points),
            reachable_entity_ids=sorted(reachable_ids),
            repository_identity=repository_identity or source_repository_identity(root),
            source_snapshot_hash=source_snapshot_hash or compute_source_snapshot_hash(root),
        )

    @staticmethod
    def _relative_path(repository_root: Path, raw_path: str) -> str:
        path = Path(raw_path)
        if path.is_absolute():
            try:
                return path.resolve(strict=True).relative_to(repository_root).as_posix()
            except (OSError, ValueError) as exc:
                raise ProviderError("OpenAnt function path escapes repository root") from exc
        resolve_source_path(repository_root, raw_path)
        return path.as_posix()

    @staticmethod
    def _canonical_newlines(value: str) -> str:
        return value.replace("\r\n", "\n").replace("\r", "\n")
