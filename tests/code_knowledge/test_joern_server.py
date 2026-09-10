from __future__ import annotations

import base64
import json
import os
import sys
import threading
import time
from pathlib import Path
from threading import Event

import pytest

from code_knowledge.joern import JOERN_IMAGE_DIGEST, JOERN_IMAGE_REFERENCE
from code_knowledge.joern_server import (
    HEARTBEAT_PATH,
    DockerJoernServerWorker,
    JoernServerSession,
    SharedDockerJoernRunner,
)
from code_knowledge.provider import SecurityProviderError
from code_knowledge.security_contracts import SecurityQuery
from security_code_mcp.joern_worker import _watch_harness_stdin
from security_code_mcp.joern_worker import parse_cli_args as parse_worker_cli_args
from security_code_mcp.stdio import parse_cli_args


INDEX_ID = "idx_" + "a" * 64


def _session(tmp_path: Path) -> tuple[Path, Path]:
    cpg = tmp_path / "index" / "cpg.bin"
    cpg.parent.mkdir()
    cpg.write_bytes(b"cpg")
    path = tmp_path / "session.json"
    value = JoernServerSession(
        run_id="harness-run",
        index_id=INDEX_ID,
        container_name="dig-joern-abcdefghijklmnop",
        cpg_path=cpg,
        lock_path=tmp_path / "query.lock",
        docker_context="desktop-linux",
        worker_pid=123,
        created_at="2026-08-10T00:00:00+00:00",
    )
    path.write_text(json.dumps(value.to_dict()), encoding="utf-8")
    return path, cpg


def test_session_requires_the_fixed_digest(tmp_path: Path) -> None:
    path, _ = _session(tmp_path)
    value = json.loads(path.read_text(encoding="utf-8"))
    value["image_digest"] = "sha256:" + "0" * 64
    path.write_text(json.dumps(value), encoding="utf-8")

    with pytest.raises(Exception, match="digest"):
        JoernServerSession.load(path)


def test_worker_command_is_digest_pinned_networkless_and_not_published(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    cpg = tmp_path / "cpg.bin"
    cpg.write_bytes(b"cpg")
    session_path = tmp_path / "session.json"
    worker = DockerJoernServerWorker(
        cpg_path=cpg,
        index_id=INDEX_ID,
        run_id="harness-run",
        session_path=session_path,
    )
    calls: list[tuple[str, ...]] = []
    monkeypatch.setattr(worker, "_container_exists", lambda: False)
    monkeypatch.setattr(worker, "_container_is_owned", lambda: False)
    monkeypatch.setattr(
        worker,
        "_run",
        lambda arguments, _timeout, _operation: calls.append(tuple(arguments)) or "container-id",
    )
    monkeypatch.setattr(worker, "_probe_ready", lambda: True)
    monkeypatch.setattr(
        worker,
        "_post",
        lambda _query, **_kwargs: {"success": True, "stdout": ""},
    )

    session = worker.start()
    try:
        command = calls[0]
        assert JOERN_IMAGE_REFERENCE in command
        assert ("--network", "none") in tuple(zip(command, command[1:]))
        assert "--read-only" in command
        assert ("--cap-drop", "ALL") in tuple(zip(command, command[1:]))
        assert "-p" not in command and "--publish" not in command
        assert "dig.image-digest={}".format(JOERN_IMAGE_DIGEST) in command
        assert session.image_digest == JOERN_IMAGE_DIGEST
        assert session_path.is_file()
    finally:
        worker.stop()


def test_shared_runner_encodes_arguments_and_reads_bounded_json(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    session_path, cpg = _session(tmp_path)
    runner = SharedDockerJoernRunner(session_path)
    raw_pattern = '"); java.lang.Runtime.getRuntime.exec("bad") //'
    query = SecurityQuery.create(
        index_id=INDEX_ID,
        kind="find_symbols",
        arguments={"pattern": raw_pattern},
        max_results=3,
    )
    operations: list[tuple[str, tuple[str, ...]]] = []

    def fake_run(arguments, _timeout, *, operation):
        command = tuple(arguments)
        operations.append((operation, command))
        if operation == "joern.shared_inspect":
            return json.dumps(
                [
                    {
                        "State": {"Running": True},
                        "Config": {
                            "Image": JOERN_IMAGE_REFERENCE,
                            "Labels": {
                                "dig.security-code-mcp": "true",
                                "dig.run-id": "harness-run",
                                "dig.index-id": INDEX_ID,
                                "dig.image-digest": JOERN_IMAGE_DIGEST,
                            },
                        },
                    }
                ]
            )
        if operation == "joern.shared_query":
            payload = command[command.index("--data-raw") + 1]
            source = json.loads(payload)["query"]
            assert raw_pattern not in source
            assert base64.b64encode(raw_pattern.encode()).decode() in source
            return json.dumps({"success": True, "stdout": "val res: Int = 1"})
        if operation == "joern.shared_result":
            return json.dumps(
                [
                    {
                        "kind": "method",
                        "summary": "known",
                        "path": "src/main.cpp",
                        "start_line": 1,
                        "end_line": 1,
                        "symbol": "known",
                        "data": {},
                    }
                ]
            )
        return ""

    monkeypatch.setattr(runner._runner, "_run", fake_run)

    rows = runner.run_query(cpg, query)

    assert rows[0]["summary"] == "known"
    assert [item[0] for item in operations] == [
        "joern.shared_inspect",
        "joern.shared_query",
        "joern.shared_result",
        "joern.shared_cleanup",
    ]


def test_stdio_accepts_shared_worker_session_argument(tmp_path: Path) -> None:
    args = parse_cli_args(
        [
            "--artifact-root",
            str(tmp_path),
            "--index-id",
            INDEX_ID,
            "--run-id",
            "agent-run",
            "--joern-session-file",
            str(tmp_path / "session.json"),
        ]
    )

    assert args.joern_session_file == tmp_path / "session.json"


def test_stdio_requires_shared_worker_session_argument(tmp_path: Path) -> None:
    with pytest.raises(SystemExit):
        parse_cli_args(
            [
                "--artifact-root",
                str(tmp_path),
                "--index-id",
                INDEX_ID,
                "--run-id",
                "agent-run",
            ]
        )


def _fake_started_worker(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    **overrides,
) -> tuple[DockerJoernServerWorker, list[tuple[str, ...]]]:
    cpg = tmp_path / "cpg.bin"
    cpg.write_bytes(b"cpg")
    worker = DockerJoernServerWorker(
        cpg_path=cpg,
        index_id=INDEX_ID,
        run_id="harness-run",
        session_path=tmp_path / "session.json",
        **overrides,
    )
    calls: list[tuple[str, ...]] = []
    monkeypatch.setattr(worker, "_container_exists", lambda: False)
    monkeypatch.setattr(worker, "_container_is_owned", lambda: False)
    monkeypatch.setattr(
        worker,
        "_run",
        lambda arguments, _timeout, _operation: calls.append(tuple(arguments)) or "container-id",
    )
    monkeypatch.setattr(worker, "_probe_ready", lambda: True)
    monkeypatch.setattr(
        worker,
        "_post",
        lambda _query, **_kwargs: {"success": True, "stdout": ""},
    )
    return worker, calls


def test_worker_container_runs_idle_watchdog(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    worker, calls = _fake_started_worker(
        tmp_path, monkeypatch, idle_timeout_seconds=300
    )

    worker.start()
    try:
        command = calls[0]
        assert command[-3] == "sh"
        assert command[-2] == "-c"
        script = command[-1]
        assert "joern --server" in script
        assert "-gt 300" in script
        assert HEARTBEAT_PATH in script
    finally:
        worker.stop()


def test_heartbeat_refreshes_container_timestamp_and_never_raises(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    worker, calls = _fake_started_worker(tmp_path, monkeypatch)
    monkeypatch.setattr(worker, "_started", True)

    worker.heartbeat()

    command = calls[-1]
    assert "exec" in command
    assert worker.container_name in command
    assert any(HEARTBEAT_PATH in argument for argument in command)

    def boom(_arguments, _timeout, _operation):
        raise SecurityProviderError("docker daemon unreachable")

    monkeypatch.setattr(worker, "_run", boom)
    worker.heartbeat()  # transient docker errors are swallowed


def test_serve_writes_heartbeats_until_stopped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    worker, _calls = _fake_started_worker(
        tmp_path,
        monkeypatch,
        idle_timeout_seconds=60,
        heartbeat_interval_seconds=0.05,
    )
    beats: list[float] = []
    monkeypatch.setattr(worker, "_started", True)
    monkeypatch.setattr(worker, "heartbeat", lambda: beats.append(time.monotonic()))
    monkeypatch.setattr(worker, "_container_is_owned", lambda: True)
    stop = Event()
    timer = threading.Timer(0.2, stop.set)
    timer.start()

    worker.serve(stop, poll_seconds=0.01)

    timer.cancel()
    assert beats


def test_worker_cli_accepts_idle_timeout(tmp_path: Path) -> None:
    args = parse_worker_cli_args(
        [
            "--artifact-root",
            str(tmp_path),
            "--index-id",
            INDEX_ID,
            "--run-id",
            "agent-run",
            "--session-file",
            str(tmp_path / "session.json"),
            "--idle-timeout",
            "120",
        ]
    )

    assert args.idle_timeout == 120.0


def test_stdin_pipe_eof_signals_stop(monkeypatch: pytest.MonkeyPatch) -> None:
    read_fd, write_fd = os.pipe()

    class FakeStdin:
        def __init__(self, fd: int) -> None:
            self.buffer = os.fdopen(fd, "rb")

        def fileno(self) -> int:
            return self.buffer.fileno()

    monkeypatch.setattr(sys, "stdin", FakeStdin(read_fd))
    stop = Event()
    _watch_harness_stdin(stop)
    try:
        assert not stop.wait(0.5)
        os.close(write_fd)  # harness process died: pipe write end is gone
        assert stop.wait(5)
    finally:
        if not stop.is_set():
            os.close(write_fd)


def test_stdin_non_pipe_is_ignored(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    devnull = tmp_path / "devnull"
    devnull.write_bytes(b"")

    class FakeStdin:
        def __init__(self, path: Path) -> None:
            self.buffer = path.open("rb")

        def fileno(self) -> int:
            return self.buffer.fileno()

    fake = FakeStdin(devnull)
    monkeypatch.setattr(sys, "stdin", fake)
    stop = Event()
    try:
        _watch_harness_stdin(stop)
        # A regular file / devnull is not a pipe: no watcher thread is started,
        # so the event is never set even though reads would return EOF.
        assert not stop.wait(0.5)
    finally:
        fake.buffer.close()
