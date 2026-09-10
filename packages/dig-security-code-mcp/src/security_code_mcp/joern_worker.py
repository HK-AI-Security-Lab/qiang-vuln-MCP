"""Lifecycle CLI for the shared, digest-pinned Joern query worker."""

from __future__ import annotations

import argparse
import json
import os
import signal
import stat
import subprocess
import sys
import time
from pathlib import Path
from threading import Event, Thread
from typing import Sequence

from code_knowledge.joern import DockerJoernProvider, SubprocessDockerJoernRunner
from code_knowledge.joern_server import DockerJoernServerWorker, JoernServerSession
from code_knowledge.provider import SecurityProviderError
from execution_audit import DurableAuditJournal, default_audit_path

from . import __version__


def parse_cli_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run one networkless Joern server for many Security Code MCP processes"
    )
    parser.add_argument("--version", action="version", version=__version__)
    parser.add_argument("--artifact-root", type=Path, required=True)
    parser.add_argument("--index-id", required=True)
    parser.add_argument("--run-id", required=True)
    parser.add_argument("--session-file", type=Path, required=True)
    parser.add_argument("--audit-jsonl", type=Path)
    parser.add_argument("--docker-context", default="auto")
    parser.add_argument("--startup-timeout", type=float, default=240)
    parser.add_argument("--idle-timeout", type=float, default=600)
    parser.add_argument("--memory", default="8g")
    parser.add_argument("--cpus", default="4")
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> None:
    config = parse_cli_args(argv)
    audit_path = config.audit_jsonl or default_audit_path("joern-worker", config.run_id)
    journal = DurableAuditJournal(audit_path, task_id=config.run_id)
    provider = DockerJoernProvider(config.artifact_root)
    manifest = provider.manifest(config.index_id)
    cpg_path = (config.artifact_root / manifest.index_id / "cpg.bin").resolve()
    worker = DockerJoernServerWorker(
        cpg_path=cpg_path,
        index_id=manifest.index_id,
        run_id=config.run_id,
        session_path=config.session_file,
        docker_context=config.docker_context,
        startup_timeout_seconds=config.startup_timeout,
        idle_timeout_seconds=config.idle_timeout,
        memory=config.memory,
        cpus=config.cpus,
        audit_journal=journal,
    )
    stop_event = Event()

    def request_stop(_signum: int, _frame: object) -> None:
        stop_event.set()

    signal.signal(signal.SIGINT, request_stop)
    if hasattr(signal, "SIGTERM"):
        signal.signal(signal.SIGTERM, request_stop)
    _watch_harness_stdin(stop_event)
    try:
        worker.start()
        worker.serve(stop_event)
    finally:
        worker.stop()


def _stdin_is_pipe() -> bool:
    try:
        return stat.S_ISFIFO(os.fstat(sys.stdin.fileno()).st_mode)
    except (OSError, ValueError):
        return False


def _watch_harness_stdin(stop_event: Event) -> None:
    """Stop the worker when the harness that spawned us dies.

    The gateway lease connects our stdin to a pipe it owns.  When the harness
    process exits for any reason — normal exit, taskkill, CI cancel — the pipe
    closes and the read returns EOF, so we stop the Joern container instead of
    waiting for the in-container watchdog TTL.  Stdin that is not a pipe
    (terminal, DEVNULL) is ignored so manual runs behave as before.
    """
    if not _stdin_is_pipe():
        return

    def wait_for_eof() -> None:
        try:
            stream = sys.stdin.buffer
            while stream is not None and stream.read(1):
                pass
        except (OSError, ValueError):
            pass
        stop_event.set()

    Thread(target=wait_for_eof, name="dig-harness-watchdog", daemon=True).start()


def _owned_labels(session: JoernServerSession) -> bool:
    command = (
        "docker",
        "--context",
        session.docker_context,
        "inspect",
        "--format",
        "{{json .Config.Labels}}",
        session.container_name,
    )
    completed = subprocess.run(
        list(command), check=False, capture_output=True, timeout=30
    )
    if completed.returncode:
        return False
    try:
        labels = json.loads(completed.stdout.decode("utf-8"))
    except json.JSONDecodeError:
        return False
    return bool(
        isinstance(labels, dict)
        and labels.get("dig.security-code-mcp") == "true"
        and labels.get("dig.run-id") == session.run_id
        and labels.get("dig.index-id") == session.index_id
        and labels.get("dig.image-digest") == session.image_digest
    )


def request_stop(
    session_path: Path,
    *,
    timeout_seconds: float = 30,
    audit_journal: DurableAuditJournal | None = None,
) -> None:
    if timeout_seconds <= 0:
        raise ValueError("timeout_seconds must be positive")
    path = Path(session_path).resolve(strict=True)
    session = JoernServerSession.load(path)
    stop_path = path.with_suffix(path.suffix + ".stop")
    temporary = stop_path.with_suffix(stop_path.suffix + ".tmp")
    temporary.write_text(
        json.dumps({"requested_at": time.time(), "worker_pid": session.worker_pid}) + "\n",
        encoding="utf-8",
    )
    temporary.replace(stop_path)
    deadline = time.monotonic() + timeout_seconds
    while path.exists() and time.monotonic() < deadline:
        time.sleep(0.1)
    if not path.exists():
        return
    runner = SubprocessDockerJoernRunner(audit_journal=audit_journal)
    if not _owned_labels(session):
        raise SecurityProviderError(
            "refusing to stop a container that is not owned by this Joern session"
        )
    runner._run(
        (
            "docker",
            "--context",
            session.docker_context,
            "stop",
            "--timeout",
            "10",
            session.container_name,
        ),
        30,
        operation="joern.server.request_stop",
    )
    cleanup_deadline = time.monotonic() + 5
    while _owned_labels(session) and time.monotonic() < cleanup_deadline:
        time.sleep(0.1)
    if path.is_file():
        current = JoernServerSession.load(path)
        if current.container_name == session.container_name:
            path.unlink()
    try:
        if stop_path.is_file():
            stop_path.unlink()
        if temporary.is_file():
            temporary.unlink()
    except OSError:
        pass


def stop_main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description="Gracefully stop one DIG Joern worker")
    parser.add_argument("--session-file", type=Path, required=True)
    parser.add_argument("--audit-jsonl", type=Path)
    parser.add_argument("--timeout", type=float, default=30)
    config = parser.parse_args(argv)
    journal = (
        DurableAuditJournal(config.audit_jsonl, task_id="joern-worker-stop")
        if config.audit_jsonl is not None
        else None
    )
    request_stop(
        config.session_file,
        timeout_seconds=config.timeout,
        audit_journal=journal,
    )


if __name__ == "__main__":
    main()
