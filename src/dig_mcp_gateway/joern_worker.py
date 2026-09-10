"""Run-scoped lifecycle lease for the shared DIG Joern worker."""

from __future__ import annotations

import os
import re
import subprocess
import time
from pathlib import Path
from typing import Any, Mapping


class JoernWorkerLeaseError(RuntimeError):
    """A shared Joern worker could not be started, validated, or stopped."""


class JoernWorkerLease:
    """Own one shared Joern worker and its validated session descriptor.

    Imports from ``dig-security-code-mcp`` are deliberately lazy so the base
    Gateway SDK remains importable without the optional code-analysis package.
    """

    def __init__(
        self,
        *,
        python_executable: str,
        repository_root: Path,
        artifact_root: Path,
        index_id: str,
        run_id: str,
        run_root: Path,
        environment: Mapping[str, str],
        docker_context: str = "auto",
        startup_timeout_seconds: float = 240.0,
        idle_timeout_seconds: float = 600.0,
    ) -> None:
        if not str(python_executable).strip():
            raise ValueError("python_executable is required")
        if not str(index_id).strip():
            raise ValueError("index_id is required")
        if startup_timeout_seconds <= 0:
            raise ValueError("startup_timeout_seconds must be positive")
        if idle_timeout_seconds <= 0:
            raise ValueError("idle_timeout_seconds must be positive")
        from .docker_runtime import resolve_docker_context

        self.python_executable = str(python_executable)
        self.repository_root = Path(repository_root).resolve(strict=True)
        self.artifact_root = Path(artifact_root).resolve(strict=True)
        self.index_id = str(index_id)
        self.run_id = _slug(run_id, 64)
        self.run_root = Path(run_root).resolve()
        self.environment = {str(key): str(value) for key, value in environment.items()}
        self.docker_context = resolve_docker_context(docker_context)
        self.startup_timeout_seconds = float(startup_timeout_seconds)
        self.idle_timeout_seconds = float(idle_timeout_seconds)
        self.session_path = self.run_root / "session.json"
        self.audit_path = self.run_root / "worker.jsonl"
        self.stdout_path = self.run_root / "worker.stdout.log"
        self.stderr_path = self.run_root / "worker.stderr.log"
        self._process: subprocess.Popen[bytes] | None = None
        self._stdout_handle: Any = None
        self._stderr_handle: Any = None
        self._state = "new"

    @property
    def state(self) -> str:
        return self._state

    def metadata(self) -> dict[str, Any]:
        return {
            "state": self._state,
            "run_id": self.run_id,
            "index_id": self.index_id,
            "session_path": str(self.session_path),
            "audit_path": str(self.audit_path),
            "docker_context": self.docker_context,
            "worker_pid": None if self._process is None else self._process.pid,
        }

    def start(self) -> Path:
        if self._process is not None or self._state == "running":
            raise JoernWorkerLeaseError("Joern worker lease is already started")
        if self._state == "closed":
            raise JoernWorkerLeaseError("Joern worker lease cannot restart after close")
        self.run_root.mkdir(parents=True, exist_ok=True)
        if self.session_path.is_file():
            self._request_stop(timeout_seconds=30)
        for stale in (
            self.session_path.with_suffix(self.session_path.suffix + ".stop"),
            self.session_path.with_suffix(self.session_path.suffix + ".stop.tmp"),
        ):
            if stale.is_file():
                stale.unlink()

        command = (
            self.python_executable,
            "-m",
            "security_code_mcp.joern_worker",
            "--artifact-root",
            str(self.artifact_root),
            "--index-id",
            self.index_id,
            "--run-id",
            self.run_id,
            "--session-file",
            str(self.session_path),
            "--audit-jsonl",
            str(self.audit_path),
            "--docker-context",
            self.docker_context,
            "--startup-timeout",
            str(self.startup_timeout_seconds),
            "--idle-timeout",
            str(self.idle_timeout_seconds),
        )
        self._state = "starting"
        self._stdout_handle = self.stdout_path.open("ab")
        self._stderr_handle = self.stderr_path.open("ab")
        creationflags = subprocess.CREATE_NO_WINDOW if os.name == "nt" else 0
        try:
            self._process = subprocess.Popen(
                command,
                cwd=self.repository_root,
                env=self.environment,
                # The worker treats stdin EOF as "harness died" and stops the
                # Joern container, so an orphaned worker never leaks it.
                stdin=subprocess.PIPE,
                stdout=self._stdout_handle,
                stderr=self._stderr_handle,
                creationflags=creationflags,
            )
            deadline = time.monotonic() + self.startup_timeout_seconds + 30
            while time.monotonic() < deadline:
                if self.session_path.is_file():
                    self._validate_session()
                    self._state = "running"
                    return self.session_path
                exit_code = self._process.poll()
                if exit_code is not None:
                    raise JoernWorkerLeaseError(
                        "Joern worker exited before readiness (code={}); inspect {}".format(
                            exit_code, self.stderr_path
                        )
                    )
                time.sleep(0.25)
            raise JoernWorkerLeaseError(
                "Joern worker did not become ready; inspect {}".format(self.stderr_path)
            )
        except Exception:
            self.close(suppress_errors=True)
            self._state = "failed"
            raise

    def close(self, *, suppress_errors: bool = False) -> None:
        if self._state == "closed":
            return
        error: Exception | None = None
        try:
            if self.session_path.is_file():
                self._request_stop(timeout_seconds=45)
            if self._process is not None:
                if self._process.stdin is not None:
                    try:
                        # EOF tells the worker to stop even if the stop file
                        # protocol failed.
                        self._process.stdin.close()
                    except OSError:
                        pass
                try:
                    self._process.wait(timeout=15)
                except subprocess.TimeoutExpired:
                    self._process.terminate()
                    self._process.wait(timeout=10)
        except Exception as exc:
            error = exc
        finally:
            self._process = None
            for handle_name in ("_stdout_handle", "_stderr_handle"):
                handle = getattr(self, handle_name)
                if handle is not None:
                    handle.close()
                    setattr(self, handle_name, None)
            self._state = "closed" if error is None else "failed"
        if error is not None and not suppress_errors:
            raise JoernWorkerLeaseError("failed to stop Joern worker: {}".format(error)) from error

    def _request_stop(self, *, timeout_seconds: float) -> None:
        try:
            from security_code_mcp.joern_worker import request_stop
        except ImportError as exc:
            raise JoernWorkerLeaseError(
                "shared Joern runtime requires dig-security-code-mcp>=1.1,<2"
            ) from exc
        request_stop(self.session_path, timeout_seconds=timeout_seconds)

    def _validate_session(self) -> None:
        try:
            from code_knowledge.joern_server import JoernServerSession
        except ImportError as exc:
            raise JoernWorkerLeaseError(
                "shared Joern runtime requires dig-security-code-mcp>=1.1,<2"
            ) from exc
        session = JoernServerSession.load(self.session_path)
        if session.run_id != self.run_id or session.index_id != self.index_id:
            raise JoernWorkerLeaseError(
                "Joern worker session does not match this analysis run"
            )

    def __enter__(self) -> "JoernWorkerLease":
        self.start()
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        self.close()


def _slug(value: str, limit: int) -> str:
    cleaned = re.sub(r"[^A-Za-z0-9_.-]+", "-", str(value)).strip("-.")
    return (cleaned or "run")[:limit]
