"""Run one digest-pinned Joern interpreter for many bounded MCP queries."""

from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import subprocess
import time
import uuid
from contextlib import contextmanager
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from threading import Event
from typing import Any, Iterator, Mapping, Sequence

from execution_audit import DurableAuditJournal

from .joern import (
    JOERN_IMAGE_DIGEST,
    JOERN_IMAGE_REFERENCE,
    JOERN_PLATFORM,
    SubprocessDockerJoernRunner,
)
from .provider import SecurityProviderError, UnsupportedQueryError
from .security_contracts import SecurityQuery


SESSION_SCHEMA_VERSION = "1.0"
SERVER_PORT = 8080
HEARTBEAT_PATH = "/tmp/dig-heartbeat"
_CONTAINER_PATTERN = re.compile(r"^dig-joern-[a-z0-9][a-z0-9_.-]{0,62}$")
_INDEX_PATTERN = re.compile(r"^idx_[0-9a-f]{64}$")
_RUN_PATTERN = re.compile(r"^[A-Za-z0-9_.-]{1,128}$")
_ANSI_PATTERN = re.compile(r"\x1b\[[0-9;]*m")
_QUERY_KINDS = frozenset(
    {
        "find_symbols",
        "read_symbol",
        "read_source_file",
        "call_graph",
        "control_flow",
        "data_flow",
        "discover_sinks",
    }
)


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _write_json_atomic(path: Path, value: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(
        json.dumps(dict(value), ensure_ascii=False, sort_keys=True, indent=2) + "\n",
        encoding="utf-8",
    )
    temporary.replace(path)


@dataclass(frozen=True)
class JoernServerSession:
    """Validated descriptor shared by one worker and many stdio MCP processes."""

    run_id: str
    index_id: str
    container_name: str
    cpg_path: Path
    lock_path: Path
    docker_context: str
    worker_pid: int
    created_at: str
    image_reference: str = JOERN_IMAGE_REFERENCE
    image_digest: str = JOERN_IMAGE_DIGEST
    schema_version: str = SESSION_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.schema_version != SESSION_SCHEMA_VERSION:
            raise ValueError("unsupported Joern server session schema")
        if not _RUN_PATTERN.fullmatch(self.run_id):
            raise ValueError("Joern server run_id is invalid")
        if not _INDEX_PATTERN.fullmatch(self.index_id):
            raise ValueError("Joern server index_id is invalid")
        if not _CONTAINER_PATTERN.fullmatch(self.container_name):
            raise ValueError("Joern server container name is invalid")
        if self.image_reference != JOERN_IMAGE_REFERENCE:
            raise ValueError("Joern server image reference is not the pinned image")
        if self.image_digest != JOERN_IMAGE_DIGEST:
            raise ValueError("Joern server image digest is not pinned")
        if not isinstance(self.worker_pid, int) or isinstance(self.worker_pid, bool) or self.worker_pid < 1:
            raise ValueError("Joern server worker_pid is invalid")
        if not str(self.docker_context).strip() or len(self.docker_context) > 128:
            raise ValueError("Joern server docker_context is invalid")
        object.__setattr__(self, "cpg_path", Path(self.cpg_path).resolve())
        object.__setattr__(self, "lock_path", Path(self.lock_path).resolve())

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "run_id": self.run_id,
            "index_id": self.index_id,
            "container_name": self.container_name,
            "cpg_path": str(self.cpg_path),
            "lock_path": str(self.lock_path),
            "docker_context": self.docker_context,
            "worker_pid": self.worker_pid,
            "created_at": self.created_at,
            "image_reference": self.image_reference,
            "image_digest": self.image_digest,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "JoernServerSession":
        try:
            arguments = dict(
                schema_version=str(value["schema_version"]),
                run_id=str(value["run_id"]),
                index_id=str(value["index_id"]),
                container_name=str(value["container_name"]),
                cpg_path=Path(str(value["cpg_path"])),
                lock_path=Path(str(value["lock_path"])),
                docker_context=str(value["docker_context"]),
                worker_pid=int(value["worker_pid"]),
                created_at=str(value["created_at"]),
                image_reference=str(value["image_reference"]),
                image_digest=str(value["image_digest"]),
            )
        except (KeyError, TypeError, ValueError) as exc:
            raise ValueError("Joern server session descriptor is invalid") from exc
        return cls(**arguments)

    @classmethod
    def load(cls, path: Path) -> "JoernServerSession":
        try:
            value = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise SecurityProviderError("Joern server session is unavailable or invalid") from exc
        if not isinstance(value, Mapping):
            raise SecurityProviderError("Joern server session must be an object")
        try:
            return cls.from_dict(value)
        except ValueError as exc:
            raise SecurityProviderError(str(exc)) from exc


class DockerJoernServerWorker:
    """Own one networkless Joern server container and its CPG lifecycle."""

    image_reference = JOERN_IMAGE_REFERENCE
    image_digest = JOERN_IMAGE_DIGEST

    def __init__(
        self,
        *,
        cpg_path: Path,
        index_id: str,
        run_id: str,
        session_path: Path,
        docker_context: str = "auto",
        startup_timeout_seconds: float = 240,
        memory: str = "8g",
        cpus: str = "4",
        idle_timeout_seconds: float = 600,
        heartbeat_interval_seconds: float = 10,
        audit_journal: DurableAuditJournal | None = None,
    ) -> None:
        if not _INDEX_PATTERN.fullmatch(index_id):
            raise ValueError("index_id is invalid")
        if not _RUN_PATTERN.fullmatch(run_id):
            raise ValueError("run_id must contain only letters, digits, dot, dash, or underscore")
        if startup_timeout_seconds <= 0:
            raise ValueError("startup_timeout_seconds must be positive")
        if idle_timeout_seconds <= 0:
            raise ValueError("idle_timeout_seconds must be positive")
        if not 0 < heartbeat_interval_seconds < idle_timeout_seconds:
            raise ValueError("heartbeat_interval_seconds must be in (0, idle_timeout_seconds)")
        from dig_mcp_gateway.docker_runtime import resolve_docker_context

        self.cpg_path = Path(cpg_path).resolve(strict=True)
        if not self.cpg_path.is_file():
            raise ValueError("cpg_path must be a file")
        self.index_id = index_id
        self.run_id = run_id
        self.session_path = Path(session_path).resolve()
        self.docker_context = resolve_docker_context(docker_context)
        self.startup_timeout_seconds = float(startup_timeout_seconds)
        self.memory = memory
        self.cpus = cpus
        self.idle_timeout_seconds = float(idle_timeout_seconds)
        self.heartbeat_interval_seconds = float(heartbeat_interval_seconds)
        self.audit_journal = audit_journal
        identity = base64.b32encode(
            hashlib.sha256(
                (run_id + "\0" + index_id + "\0" + str(self.session_path)).encode("utf-8")
            ).digest()[:10]
        ).decode("ascii").lower().rstrip("=")
        self.container_name = "dig-joern-" + identity
        self.lock_path = self.session_path.with_suffix(self.session_path.suffix + ".lock")
        self.stop_path = self.session_path.with_suffix(self.session_path.suffix + ".stop")
        self._runner = SubprocessDockerJoernRunner(
            docker_command="docker",
            query_timeout_seconds=300,
            memory=memory,
            cpus=cpus,
            audit_journal=audit_journal,
        )
        self._started = False

    def _docker(self, *arguments: str) -> tuple[str, ...]:
        return ("docker", "--context", self.docker_context, *arguments)

    def _run(self, arguments: Sequence[str], timeout: float, operation: str) -> str:
        return self._runner._run(tuple(arguments), timeout, operation=operation)

    def _post(self, query: str, *, timeout: float, operation: str) -> Mapping[str, Any]:
        payload = json.dumps({"query": query}, ensure_ascii=True, separators=(",", ":"))
        stdout = self._run(
            self._docker(
                "exec",
                self.container_name,
                "curl",
                "--silent",
                "--show-error",
                "--fail",
                "--max-time",
                str(max(1, int(timeout))),
                "-H",
                "Content-Type: application/json",
                "--data-raw",
                payload,
                "http://127.0.0.1:{}/query-sync".format(SERVER_PORT),
            ),
            timeout + 10,
            operation,
        )
        try:
            response = json.loads(stdout)
        except json.JSONDecodeError as exc:
            raise SecurityProviderError("Joern server returned invalid JSON") from exc
        if not isinstance(response, Mapping) or response.get("success") is not True:
            raise SecurityProviderError("Joern server rejected the interpreter request")
        rendered = _ANSI_PATTERN.sub("", str(response.get("stdout", "")))
        if "error found" in rendered or "-- [E" in rendered or "Exception" in rendered:
            raise SecurityProviderError("Joern server query failed: {}".format(rendered[-1000:]))
        return response

    def _probe_ready(self) -> bool:
        payload = json.dumps({"query": "1 + 1"}, separators=(",", ":"))
        try:
            completed = subprocess.run(
                list(
                    self._docker(
                        "exec",
                        self.container_name,
                        "curl",
                        "--silent",
                        "--show-error",
                        "--fail",
                        "--max-time",
                        "5",
                        "-H",
                        "Content-Type: application/json",
                        "--data-raw",
                        payload,
                        "http://127.0.0.1:{}/query-sync".format(SERVER_PORT),
                    )
                ),
                check=False,
                capture_output=True,
                timeout=15,
            )
        except (OSError, subprocess.TimeoutExpired):
            return False
        if completed.returncode:
            return False
        try:
            response = json.loads(completed.stdout.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return False
        return isinstance(response, Mapping) and response.get("success") is True

    def _container_exists(self) -> bool:
        completed = subprocess.run(
            list(self._docker("inspect", self.container_name)),
            check=False,
            capture_output=True,
            timeout=30,
        )
        return completed.returncode == 0

    def _container_is_owned(self) -> bool:
        if not self._container_exists():
            return False
        completed = subprocess.run(
            list(
                self._docker(
                    "inspect",
                    "--format",
                    "{{json .Config.Labels}}",
                    self.container_name,
                )
            ),
            check=False,
            capture_output=True,
            timeout=30,
        )
        if completed.returncode:
            return False
        try:
            labels = json.loads(completed.stdout.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError):
            return False
        return bool(
            isinstance(labels, Mapping)
            and labels.get("dig.security-code-mcp") == "true"
            and labels.get("dig.run-id") == self.run_id
            and labels.get("dig.index-id") == self.index_id
            and labels.get("dig.image-digest") == self.image_digest
        )

    def start(self) -> JoernServerSession:
        if self._started:
            raise SecurityProviderError("Joern server worker is already started")
        if self.session_path.exists():
            raise SecurityProviderError("Joern server session path already exists")
        if self.stop_path.exists():
            raise SecurityProviderError("Joern server stop request already exists")
        if self._container_exists():
            raise SecurityProviderError("Joern server container name already exists")
        server_script = Path(__file__).with_name("joern_scripts") / "controlled_server_query.sc"
        if not server_script.is_file():
            raise SecurityProviderError("controlled Joern server query script is missing")
        command = self._docker(
            "run",
            "-d",
            "--rm",
            "--name",
            self.container_name,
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
            "--label",
            "dig.security-code-mcp=true",
            "--label",
            "dig.run-id={}".format(self.run_id),
            "--label",
            "dig.index-id={}".format(self.index_id),
            "--label",
            "dig.image-digest={}".format(self.image_digest),
            "--tmpfs",
            "/tmp:rw,exec,nosuid,size=1g",
            "--tmpfs",
            "/root:rw,nosuid,size=1g",
            "--tmpfs",
            "/app/workspace:rw,nosuid,size=2g",
            "--mount",
            self._runner._mount(self.cpg_path.parent, "/index", readonly=True),
            self.image_reference,
            "sh",
            "-c",
            self._server_watchdog_script(),
        )
        try:
            self._run(command, 60, "joern.server.start")
            self._started = True
            deadline = time.monotonic() + self.startup_timeout_seconds
            while time.monotonic() < deadline:
                if self._probe_ready():
                    break
                time.sleep(1)
            else:
                raise SecurityProviderError("Joern server did not become ready before timeout")
            self._post(
                "1 + 1",
                timeout=5,
                operation="joern.server.health",
            )
            self._post(
                'importCpg("/index/cpg.bin")',
                timeout=120,
                operation="joern.server.import_cpg",
            )
            self._post(
                server_script.read_text(encoding="utf-8"),
                timeout=120,
                operation="joern.server.bootstrap",
            )
            session = JoernServerSession(
                run_id=self.run_id,
                index_id=self.index_id,
                container_name=self.container_name,
                cpg_path=self.cpg_path,
                lock_path=self.lock_path,
                docker_context=self.docker_context,
                worker_pid=os.getpid(),
                created_at=_utc_now(),
            )
            _write_json_atomic(self.session_path, session.to_dict())
            return session
        except Exception:
            self.stop()
            raise

    def _server_watchdog_script(self) -> str:
        """Shell wrapper: run joern and kill it once heartbeats stop.

        The worker refreshes HEARTBEAT_PATH via ``docker exec``.  When every
        host-side process is gone (harness killed, worker killed, CI cancel),
        heartbeats stop and the container exits on its own; ``--rm`` then
        removes it.  This is the last-resort reclamation path.
        """
        ttl = int(self.idle_timeout_seconds)
        return (
            "joern --server --server-host 127.0.0.1 --server-port {port} &\n"
            "server_pid=$!\n"
            "started=$(date +%s)\n"
            'while kill -0 "$server_pid" 2>/dev/null; do\n'
            "  if [ -f {heartbeat} ]; then\n"
            '    last=$(cat {heartbeat} 2>/dev/null || echo "$started")\n'
            "  else\n"
            "    last=$started\n"
            "  fi\n"
            "  now=$(date +%s)\n"
            '  if [ $((now - last)) -gt {ttl} ]; then\n'
            '    kill "$server_pid" 2>/dev/null\n'
            "    sleep 2\n"
            '    kill -9 "$server_pid" 2>/dev/null\n'
            "    exit 0\n"
            "  fi\n"
            "  sleep 5\n"
            "done\n"
            'wait "$server_pid"\n'
        ).format(port=SERVER_PORT, heartbeat=HEARTBEAT_PATH, ttl=ttl)

    def heartbeat(self) -> None:
        """Refresh the in-container watchdog timestamp (best effort)."""
        if not self._started:
            return
        try:
            self._run(
                self._docker(
                    "exec",
                    self.container_name,
                    "sh",
                    "-c",
                    "date +%s > {}".format(HEARTBEAT_PATH),
                ),
                15,
                "joern.server.heartbeat",
            )
        except Exception:
            # Transient docker errors must not kill the worker; the watchdog
            # TTL is large enough to tolerate missed beats.
            pass

    def serve(self, stop_event: Event, *, poll_seconds: float = 1.0) -> None:
        if not self._started:
            self.start()
        last_heartbeat = 0.0
        while not stop_event.wait(poll_seconds):
            if self.stop_path.is_file():
                return
            now = time.monotonic()
            if now - last_heartbeat >= self.heartbeat_interval_seconds:
                self.heartbeat()
                last_heartbeat = now
            if not self._container_is_owned():
                raise SecurityProviderError("Joern server container stopped unexpectedly")

    def stop(self) -> None:
        try:
            if self._container_is_owned():
                self._run(
                    self._docker("stop", "--timeout", "10", self.container_name),
                    30,
                    "joern.server.stop",
                )
        finally:
            self._started = False
            try:
                if self.session_path.is_file():
                    current = JoernServerSession.load(self.session_path)
                    if current.container_name == self.container_name and current.worker_pid == os.getpid():
                        self.session_path.unlink()
            except (OSError, SecurityProviderError):
                pass
            try:
                if self.stop_path.is_file():
                    self.stop_path.unlink()
            except OSError:
                pass


@contextmanager
def _cross_process_lock(path: Path, timeout_seconds: float) -> Iterator[None]:
    path.parent.mkdir(parents=True, exist_ok=True)
    handle = path.open("a+b")
    handle.seek(0, os.SEEK_END)
    if handle.tell() == 0:
        handle.write(b"\0")
        handle.flush()
    deadline = time.monotonic() + timeout_seconds
    acquired = False
    try:
        while not acquired:
            handle.seek(0)
            try:
                if os.name == "nt":
                    import msvcrt

                    msvcrt.locking(handle.fileno(), msvcrt.LK_NBLCK, 1)
                else:
                    import fcntl

                    fcntl.flock(handle.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
                acquired = True
            except OSError:
                if time.monotonic() >= deadline:
                    raise SecurityProviderError("timed out waiting for the shared Joern query lock")
                time.sleep(0.05)
        yield
    finally:
        if acquired:
            handle.seek(0)
            if os.name == "nt":
                import msvcrt

                msvcrt.locking(handle.fileno(), msvcrt.LK_UNLCK, 1)
            else:
                import fcntl

                fcntl.flock(handle.fileno(), fcntl.LOCK_UN)
        handle.close()


class SharedDockerJoernRunner:
    """Use a worker-owned Joern JVM while retaining the bounded query surface."""

    image_reference = JOERN_IMAGE_REFERENCE
    image_digest = JOERN_IMAGE_DIGEST

    def __init__(
        self,
        session_path: Path,
        *,
        query_timeout_seconds: float = 300,
        audit_journal: DurableAuditJournal | None = None,
    ) -> None:
        self.session_path = Path(session_path).resolve(strict=True)
        self.session = JoernServerSession.load(self.session_path)
        self.query_timeout_seconds = float(query_timeout_seconds)
        self._runner = SubprocessDockerJoernRunner(
            query_timeout_seconds=query_timeout_seconds,
            audit_journal=audit_journal,
        )
        self._session_verified = False

    def _docker(self, *arguments: str) -> tuple[str, ...]:
        return ("docker", "--context", self.session.docker_context, *arguments)

    def build_index(self, source_root: Path, cpg_path: Path) -> str:
        return self._runner.build_index(source_root, cpg_path)

    @staticmethod
    def _encoded(value: Any) -> str:
        return base64.b64encode(str(value).encode("utf-8")).decode("ascii")

    def _call_source(self, query: SecurityQuery, output_path: str) -> str:
        if query.kind not in _QUERY_KINDS:
            raise UnsupportedQueryError("unsupported Joern query kind: {}".format(query.kind))
        values = {
            "pattern": self._encoded(query.arguments.get("pattern", "")),
            "path": self._encoded(query.arguments.get("path", "")),
            "symbol": self._encoded(query.arguments.get("symbol", "")),
            "source": self._encoded(query.arguments.get("source", "")),
            "sink": self._encoded(query.arguments.get("sink", "")),
            "source_kind": self._encoded(query.arguments.get("source_kind", "call")),
            "sink_kind": self._encoded(query.arguments.get("sink_kind", "call")),
            "start_line": self._encoded(query.arguments.get("start_line", "")),
            "end_line": self._encoded(query.arguments.get("end_line", "")),
        }
        direction = str(query.arguments.get("direction", "forward"))
        if direction not in {"forward", "reverse"}:
            raise SecurityProviderError("call_graph direction must be forward or reverse")
        return (
            'digControlledQuery("{out}","{kind}","{pattern}","{path}",'
            '"{symbol}","{direction}","{source}","{sink}","{source_kind}",'
            '"{sink_kind}","{start_line}","{end_line}",{limit},{depth})'
        ).format(
            out=output_path,
            kind=query.kind,
            pattern=values["pattern"],
            path=values["path"],
            symbol=values["symbol"],
            direction=direction,
            source=values["source"],
            sink=values["sink"],
            source_kind=values["source_kind"],
            sink_kind=values["sink_kind"],
            start_line=values["start_line"],
            end_line=values["end_line"],
            limit=query.max_results + 1,
            depth=query.max_depth,
        )

    def _verify_session_container(self) -> None:
        if self._session_verified:
            return
        stdout = self._runner._run(
            self._docker("inspect", self.session.container_name),
            30,
            operation="joern.shared_inspect",
        )
        try:
            inspected = json.loads(stdout)
            container = inspected[0]
            labels = container["Config"]["Labels"]
            valid = (
                container["State"]["Running"] is True
                and container["Config"]["Image"] == self.image_reference
                and labels.get("dig.security-code-mcp") == "true"
                and labels.get("dig.run-id") == self.session.run_id
                and labels.get("dig.index-id") == self.session.index_id
                and labels.get("dig.image-digest") == self.image_digest
            )
        except (IndexError, KeyError, TypeError, json.JSONDecodeError):
            valid = False
        if not valid:
            raise SecurityProviderError(
                "Joern server container does not match the validated session"
            )
        self._session_verified = True

    def _post(self, query: str) -> None:
        payload = json.dumps({"query": query}, ensure_ascii=True, separators=(",", ":"))
        stdout = self._runner._run(
            self._docker(
                "exec",
                self.session.container_name,
                "curl",
                "--silent",
                "--show-error",
                "--fail",
                "--max-time",
                str(max(1, int(self.query_timeout_seconds))),
                "-H",
                "Content-Type: application/json",
                "--data-raw",
                payload,
                "http://127.0.0.1:{}/query-sync".format(SERVER_PORT),
            ),
            self.query_timeout_seconds + 10,
            operation="joern.shared_query",
        )
        try:
            response = json.loads(stdout)
        except json.JSONDecodeError as exc:
            raise SecurityProviderError("Joern server returned invalid JSON") from exc
        rendered = _ANSI_PATTERN.sub("", str(response.get("stdout", ""))) if isinstance(response, Mapping) else ""
        if (
            not isinstance(response, Mapping)
            or response.get("success") is not True
            or "error found" in rendered
            or "-- [E" in rendered
            or "Exception" in rendered
        ):
            raise SecurityProviderError("shared Joern query failed: {}".format(rendered[-1000:]))

    def run_query(self, cpg_path: Path, query: SecurityQuery) -> Sequence[Mapping[str, Any]]:
        self._verify_session_container()
        if Path(cpg_path).resolve() != self.session.cpg_path:
            raise SecurityProviderError("Joern server session does not match the requested CPG")
        if query.index_id != self.session.index_id:
            raise SecurityProviderError("Joern server session does not match the requested index")
        output_path = "/tmp/dig-query-{}.json".format(uuid.uuid4().hex)
        with _cross_process_lock(self.session.lock_path, self.query_timeout_seconds):
            try:
                self._post(self._call_source(query, output_path))
                payload = self._runner._run(
                    self._docker("exec", self.session.container_name, "cat", output_path),
                    30,
                    operation="joern.shared_result",
                )
            finally:
                try:
                    self._runner._run(
                        self._docker(
                            "exec", self.session.container_name, "rm", "-f", "--", output_path
                        ),
                        30,
                        operation="joern.shared_cleanup",
                    )
                except SecurityProviderError:
                    pass
        try:
            value = json.loads(payload)
        except json.JSONDecodeError as exc:
            raise SecurityProviderError("shared Joern query did not produce valid JSON") from exc
        if not isinstance(value, list) or not all(isinstance(row, Mapping) for row in value):
            raise SecurityProviderError("shared Joern query JSON must be a list of rows")
        return value
