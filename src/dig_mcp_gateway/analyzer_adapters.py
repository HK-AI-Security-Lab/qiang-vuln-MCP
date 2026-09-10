"""Adapters for SARIF files and optional Semgrep/CodeQL command-line tools."""

from __future__ import annotations

import json
import shutil
import time
from pathlib import Path
from typing import Any, Mapping, Sequence

from .analyzers import (
    AnalyzerArtifact,
    AnalyzerError,
    AnalyzerRequest,
    AnalyzerResult,
    CommandRunner,
    CommandSpec,
    SubprocessCommandRunner,
    file_sha256,
)
from .sarif import load_sarif, normalize_sarif


def _executable_available(executable: str) -> bool:
    candidate = Path(executable)
    if candidate.parent != Path("."):
        return candidate.is_file()
    return shutil.which(executable) is not None


def _failure(service: str, message: str, elapsed_ms: int = 0) -> AnalyzerResult:
    return AnalyzerResult(
        service=service,
        status="failed",
        diagnostics=(str(message)[:4000],),
        elapsed_ms=max(0, elapsed_ms),
    )


class SarifFileProvider:
    """Normalize an existing SARIF artifact owned by an external or fixture run."""

    def __init__(self, service: str, path: str | Path) -> None:
        self.service = str(service)
        self.path = Path(path)

    def availability(self) -> tuple[bool, str]:
        return self.path.is_file(), "SARIF artifact is missing: {}".format(self.path)

    def analyze(self, request: AnalyzerRequest) -> AnalyzerResult:
        started = time.monotonic()
        try:
            path = self.path.resolve()
            digest = file_sha256(path)
            artifact = AnalyzerArtifact(
                service=self.service,
                format="sarif",
                path=path,
                sha256=digest,
                metadata={"source": "external"},
            )
            evidence = normalize_sarif(
                load_sarif(path),
                service=self.service,
                repository_root=request.repository_root,
                artifact_sha256=digest,
                snapshot_id=request.snapshot_id,
            )
            return AnalyzerResult(
                service=self.service,
                status="ok",
                evidence=evidence,
                artifacts=(artifact,),
                elapsed_ms=int((time.monotonic() - started) * 1000),
            )
        except Exception as exc:
            return _failure(
                self.service,
                "{}: {}".format(type(exc).__name__, exc),
                int((time.monotonic() - started) * 1000),
            )


class _SarifCliProvider:
    service = ""

    def __init__(
        self,
        *,
        executable: str,
        runner: CommandRunner | None = None,
    ) -> None:
        self.executable = str(executable)
        self.runner = runner or SubprocessCommandRunner()

    def availability(self) -> tuple[bool, str]:
        available = _executable_available(self.executable)
        return available, "executable is not available: {}".format(self.executable)

    def _normalize_output(
        self,
        request: AnalyzerRequest,
        output: Path,
        *,
        elapsed_ms: int,
        metadata: Mapping[str, Any],
    ) -> AnalyzerResult:
        try:
            digest = file_sha256(output)
            artifact = AnalyzerArtifact(
                service=self.service,
                format="sarif",
                path=output,
                sha256=digest,
                metadata=metadata,
            )
            evidence = normalize_sarif(
                load_sarif(output),
                service=self.service,
                repository_root=request.repository_root,
                artifact_sha256=digest,
                snapshot_id=request.snapshot_id,
            )
            return AnalyzerResult(
                service=self.service,
                status="ok",
                evidence=evidence,
                artifacts=(artifact,),
                elapsed_ms=elapsed_ms,
            )
        except Exception as exc:
            return _failure(self.service, "invalid SARIF output: {}".format(exc), elapsed_ms)


class SemgrepProvider(_SarifCliProvider):
    service = "semgrep"

    def __init__(
        self,
        configs: Sequence[str | Path],
        *,
        executable: str = "semgrep",
        runner: CommandRunner | None = None,
    ) -> None:
        super().__init__(executable=executable, runner=runner)
        self.configs = tuple(str(item) for item in configs)
        if not self.configs:
            raise AnalyzerError("Semgrep requires at least one explicit rules config")

    def analyze(self, request: AnalyzerRequest) -> AnalyzerResult:
        request.workspace.mkdir(parents=True, exist_ok=True)
        output = request.workspace / "{}-semgrep.sarif".format(request.run_id)
        argv = [self.executable, "scan", "--sarif", "--output", str(output)]
        for config in self.configs:
            argv.extend(("--config", config))
        for include in request.include_paths:
            argv.extend(("--include", include))
        for exclude in request.exclude_paths:
            argv.extend(("--exclude", exclude))
        argv.append(str(request.repository_root))
        result = self.runner.run(
            CommandSpec(
                argv=tuple(argv),
                cwd=request.repository_root,
                timeout_seconds=request.timeout_seconds,
            )
        )
        if result.returncode != 0 or not output.is_file():
            detail = "timed out" if result.timed_out else result.stderr or result.stdout
            return _failure(self.service, detail or "Semgrep did not produce SARIF", result.elapsed_ms)
        return self._normalize_output(
            request,
            output,
            elapsed_ms=result.elapsed_ms,
            metadata={"command": "semgrep scan", "configs": list(self.configs)},
        )


class CodeQLProvider(_SarifCliProvider):
    service = "codeql"

    def __init__(
        self,
        languages: Sequence[str],
        query_suites: Sequence[str | Path],
        *,
        executable: str = "codeql",
        build_command: Sequence[str] = (),
        runner: CommandRunner | None = None,
    ) -> None:
        super().__init__(executable=executable, runner=runner)
        self.languages = tuple(map(str, languages))
        self.query_suites = tuple(str(item) for item in query_suites)
        self.build_command = tuple(map(str, build_command))
        if not self.languages or not self.query_suites:
            raise AnalyzerError("CodeQL requires explicit languages and query suites")

    def analyze(self, request: AnalyzerRequest) -> AnalyzerResult:
        request.workspace.mkdir(parents=True, exist_ok=True)
        database = request.workspace / "{}-codeql-db".format(request.run_id)
        output = request.workspace / "{}-codeql.sarif".format(request.run_id)
        if database.exists() or output.exists():
            return _failure(self.service, "CodeQL output path already exists for run_id")
        create_argv = [
            self.executable,
            "database",
            "create",
            str(database),
            "--source-root={}".format(request.repository_root),
            "--language={}".format(",".join(self.languages)),
        ]
        if self.build_command:
            create_argv.append("--command={}".format(" ".join(self.build_command)))
        create = self.runner.run(
            CommandSpec(
                argv=tuple(create_argv),
                cwd=request.repository_root,
                timeout_seconds=request.timeout_seconds,
            )
        )
        if create.returncode != 0:
            detail = "timed out" if create.timed_out else create.stderr or create.stdout
            return _failure(self.service, detail or "CodeQL database create failed", create.elapsed_ms)
        analyze_argv = (
            self.executable,
            "database",
            "analyze",
            str(database),
            *self.query_suites,
            "--format=sarif-latest",
            "--output={}".format(output),
        )
        analyze = self.runner.run(
            CommandSpec(
                argv=tuple(analyze_argv),
                cwd=request.repository_root,
                timeout_seconds=request.timeout_seconds,
            )
        )
        elapsed = create.elapsed_ms + analyze.elapsed_ms
        if analyze.returncode != 0 or not output.is_file():
            detail = "timed out" if analyze.timed_out else analyze.stderr or analyze.stdout
            return _failure(self.service, detail or "CodeQL did not produce SARIF", elapsed)
        return self._normalize_output(
            request,
            output,
            elapsed_ms=elapsed,
            metadata={
                "command": "codeql database create/analyze",
                "languages": list(self.languages),
                "query_suites": list(self.query_suites),
            },
        )
