"""Transport-neutral analyzer execution contracts and orchestration."""

from __future__ import annotations

import json
import os
import re
import subprocess
import time
from dataclasses import dataclass, field
from hashlib import sha256
from pathlib import Path, PurePosixPath
from types import MappingProxyType
from typing import Any, Iterable, Mapping, Protocol, Sequence

from .analysis_profiles import AnalysisProfile, coerce_analysis_profile
from .evidence import EvidenceReference, EvidenceRegistry
from .protocol import validate_evidence
from .version import EVIDENCE_PROTOCOL_VERSION


ANALYZER_STATUSES = frozenset({"ok", "unavailable", "failed", "skipped"})
ARTIFACT_FORMATS = frozenset({"sarif", "scip-json", "syntax-json", "native"})
_RUN_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")


class AnalyzerError(RuntimeError):
    """An analyzer provider or execution contract is invalid."""


def canonical_json(value: Any) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )


def stable_digest(value: Any) -> str:
    return sha256(canonical_json(value).encode("utf-8")).hexdigest()


def file_sha256(path: str | Path) -> str:
    digest = sha256()
    with Path(path).open("rb") as handle:
        for block in iter(lambda: handle.read(1024 * 1024), b""):
            digest.update(block)
    return digest.hexdigest()


def make_evidence(
    *,
    service: str,
    kind: str,
    summary: str,
    locations: Sequence[Mapping[str, Any]],
    data: Mapping[str, Any],
    provenance: Mapping[str, Any],
    snapshot_id: str = "",
) -> dict[str, Any]:
    """Create stable protocol-1.x evidence without assigning finding semantics."""

    identity = {
        "service": str(service),
        "kind": str(kind),
        "summary": str(summary),
        "locations": [dict(item) for item in locations],
        "data": dict(data),
        "snapshot_id": str(snapshot_id),
    }
    value: dict[str, Any] = {
        "schema_version": EVIDENCE_PROTOCOL_VERSION,
        "evidence_id": "{}:{}".format(service, stable_digest(identity)[:24]),
        "kind": str(kind),
        "summary": str(summary),
        "locations": [dict(item) for item in locations],
        "data": dict(data),
        "provenance": dict(provenance),
    }
    if snapshot_id:
        value["snapshot_id"] = str(snapshot_id)
    validate_evidence(value)
    return value


@dataclass(frozen=True)
class AnalyzerRequest:
    repository_root: Path
    workspace: Path
    run_id: str
    snapshot_id: str = ""
    timeout_seconds: float = 900.0
    include_paths: tuple[str, ...] = ()
    exclude_paths: tuple[str, ...] = ()
    options: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        repository = Path(self.repository_root).resolve()
        workspace = Path(self.workspace).resolve()
        if not repository.is_dir():
            raise AnalyzerError("repository_root must be an existing directory")
        if _RUN_ID.fullmatch(str(self.run_id)) is None:
            raise AnalyzerError("run_id is required")
        if self.timeout_seconds <= 0:
            raise AnalyzerError("timeout_seconds must be positive")
        for pattern in (*self.include_paths, *self.exclude_paths):
            path = PurePosixPath(str(pattern).replace("\\", "/"))
            if path.is_absolute() or ".." in path.parts:
                raise AnalyzerError("path patterns must be repository-relative")
        object.__setattr__(self, "repository_root", repository)
        object.__setattr__(self, "workspace", workspace)
        object.__setattr__(self, "include_paths", tuple(map(str, self.include_paths)))
        object.__setattr__(self, "exclude_paths", tuple(map(str, self.exclude_paths)))
        object.__setattr__(self, "options", MappingProxyType(dict(self.options)))


@dataclass(frozen=True)
class AnalyzerArtifact:
    service: str
    format: str
    path: Path
    sha256: str
    metadata: Mapping[str, Any] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if self.format not in ARTIFACT_FORMATS:
            raise AnalyzerError("unsupported analyzer artifact format: {}".format(self.format))
        if len(str(self.sha256)) != 64:
            raise AnalyzerError("artifact sha256 must be a hexadecimal digest")
        try:
            int(str(self.sha256), 16)
        except ValueError as exc:
            raise AnalyzerError("artifact sha256 must be a hexadecimal digest") from exc
        object.__setattr__(self, "path", Path(self.path).resolve())
        object.__setattr__(self, "metadata", MappingProxyType(dict(self.metadata)))


@dataclass(frozen=True)
class AnalyzerResult:
    service: str
    status: str
    evidence: tuple[Mapping[str, Any], ...] = ()
    artifacts: tuple[AnalyzerArtifact, ...] = ()
    diagnostics: tuple[str, ...] = ()
    elapsed_ms: int = 0

    def __post_init__(self) -> None:
        if self.status not in ANALYZER_STATUSES:
            raise AnalyzerError("unsupported analyzer status: {}".format(self.status))
        for item in self.evidence:
            validate_evidence(item)
        if self.elapsed_ms < 0:
            raise AnalyzerError("elapsed_ms must not be negative")


class AnalyzerProvider(Protocol):
    service: str

    def availability(self) -> tuple[bool, str]: ...

    def analyze(self, request: AnalyzerRequest) -> AnalyzerResult: ...


@dataclass(frozen=True)
class CommandSpec:
    argv: tuple[str, ...]
    cwd: Path
    timeout_seconds: float
    environment: Mapping[str, str] = field(default_factory=dict)

    def __post_init__(self) -> None:
        if not self.argv or not all(str(item) for item in self.argv):
            raise AnalyzerError("command argv must contain non-empty values")
        if self.timeout_seconds <= 0:
            raise AnalyzerError("command timeout_seconds must be positive")
        object.__setattr__(self, "argv", tuple(map(str, self.argv)))
        object.__setattr__(self, "cwd", Path(self.cwd).resolve())
        object.__setattr__(self, "environment", MappingProxyType(dict(self.environment)))


@dataclass(frozen=True)
class CommandResult:
    returncode: int
    stdout: str
    stderr: str
    elapsed_ms: int
    timed_out: bool = False


class CommandRunner(Protocol):
    def run(self, spec: CommandSpec) -> CommandResult: ...


class SubprocessCommandRunner:
    """Run bounded argv commands without a shell or inherited secret-rich env."""

    def __init__(
        self,
        *,
        inherited_environment: Sequence[str] = ("PATH", "PATHEXT", "SYSTEMROOT", "TEMP", "TMP"),
        output_limit: int = 32_000,
    ) -> None:
        self.inherited_environment = tuple(inherited_environment)
        self.output_limit = int(output_limit)
        if self.output_limit < 1024:
            raise AnalyzerError("output_limit must be at least 1024")

    def run(self, spec: CommandSpec) -> CommandResult:
        environment = {
            name: os.environ[name]
            for name in self.inherited_environment
            if name in os.environ
        }
        environment.update(spec.environment)
        started = time.monotonic()
        try:
            completed = subprocess.run(
                list(spec.argv),
                cwd=spec.cwd,
                env=environment,
                stdin=subprocess.DEVNULL,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
                text=True,
                encoding="utf-8",
                errors="replace",
                timeout=spec.timeout_seconds,
                shell=False,
                check=False,
            )
            return CommandResult(
                returncode=completed.returncode,
                stdout=completed.stdout[-self.output_limit :],
                stderr=completed.stderr[-self.output_limit :],
                elapsed_ms=int((time.monotonic() - started) * 1000),
            )
        except subprocess.TimeoutExpired as exc:
            stdout = exc.stdout.decode("utf-8", "replace") if isinstance(exc.stdout, bytes) else (exc.stdout or "")
            stderr = exc.stderr.decode("utf-8", "replace") if isinstance(exc.stderr, bytes) else (exc.stderr or "")
            return CommandResult(
                returncode=-1,
                stdout=stdout[-self.output_limit :],
                stderr=stderr[-self.output_limit :],
                elapsed_ms=int((time.monotonic() - started) * 1000),
                timed_out=True,
            )


class AnalyzerRegistry:
    def __init__(self, providers: Iterable[AnalyzerProvider] = ()) -> None:
        self._providers: dict[str, AnalyzerProvider] = {}
        for provider in providers:
            self.register(provider)

    def register(self, provider: AnalyzerProvider) -> None:
        service = str(provider.service)
        if service in self._providers:
            raise AnalyzerError("duplicate analyzer provider: {}".format(service))
        self._providers[service] = provider

    @property
    def services(self) -> frozenset[str]:
        return frozenset(self._providers)

    def provider(self, service: str) -> AnalyzerProvider:
        try:
            return self._providers[str(service)]
        except KeyError as exc:
            raise AnalyzerError("analyzer provider is not registered: {}".format(service)) from exc

    def run(self, service: str, request: AnalyzerRequest) -> AnalyzerResult:
        provider = self.provider(service)
        available, reason = provider.availability()
        if not available:
            return AnalyzerResult(service=service, status="unavailable", diagnostics=(reason,))
        return provider.analyze(request)


@dataclass(frozen=True)
class AnalysisRunReport:
    profile: str
    results: tuple[AnalyzerResult, ...]
    references: tuple[EvidenceReference, ...]

    @property
    def ok(self) -> bool:
        return all(item.status in {"ok", "skipped"} for item in self.results)


class AnalyzerOrchestrator:
    """Run profile-selected non-MCP providers and persist factual evidence."""

    def __init__(
        self,
        registry: AnalyzerRegistry,
        *,
        evidence_registry: EvidenceRegistry | None = None,
    ) -> None:
        self.registry = registry
        self.evidence_registry = evidence_registry

    def run(
        self,
        profile: AnalysisProfile | Mapping[str, Any] | str,
        request: AnalyzerRequest,
        *,
        activations: Iterable[str] = ("eager",),
    ) -> AnalysisRunReport:
        selected = coerce_analysis_profile(profile)
        allowed = frozenset(map(str, activations))
        results: list[AnalyzerResult] = []
        references: list[EvidenceReference] = []
        for service in sorted(self.registry.services):
            policy = selected.service(service)
            if policy.activation not in allowed:
                continue
            result = self.registry.run(service, request)
            results.append(result)
            if result.status == "ok" and self.evidence_registry is not None:
                references.extend(
                    self.evidence_registry.record(item, service=service)
                    for item in result.evidence
                )
        return AnalysisRunReport(
            profile=selected.name,
            results=tuple(results),
            references=tuple(references),
        )
