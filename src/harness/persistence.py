"""Fail-closed checkpoint and JSONL trace persistence for Harness runs."""

from __future__ import annotations

import json
import os
import time
import uuid
from hashlib import sha256
from pathlib import Path
from typing import Any, Callable, Optional

from .contracts import (
    AgentState,
    HarnessConfig,
    ProcessTrace,
    TraceEvent,
    require_supported_schema,
    stable_hash,
)
from .sanitize import TraceSanitizationError, sanitize_trace_value


class CheckpointIntegrityError(ValueError):
    """A checkpoint, trace, version, or pinned hash could not be trusted."""


class CheckpointInterrupted(RuntimeError):
    """An injected interruption occurred after a durable checkpoint boundary."""


class CheckpointStore:
    """Atomically stores the state and canonical event batch before JSONL projection."""

    def __init__(
        self,
        root: Path,
        *,
        failure_hook: Optional[Callable[[str], None]] = None,
    ) -> None:
        self.root = Path(root)
        self._failure_hook = failure_hook

    def paths_for(self, run_id: str) -> tuple[Path, Path]:
        if not isinstance(run_id, str) or not run_id or Path(run_id).name != run_id:
            raise ValueError("run_id must be a simple non-empty identifier")
        run_dir = self.root / run_id
        return run_dir / "checkpoint.json", run_dir / "trace.jsonl"

    def commit(self, state: AgentState, trace: ProcessTrace) -> tuple[Path, Path]:
        self._validate_pair(state, trace)
        checkpoint_path, trace_path = self.paths_for(state.run_id)
        try:
            state_document = sanitize_trace_value(state.to_dict())
            trace_document = sanitize_trace_value(trace.to_dict())
        except TraceSanitizationError:
            raise
        trace_text = trace.to_jsonl()
        document = {
            "schema_version": "1.0",
            "run_id": state.run_id,
            "config_hash": state.config_hash,
            "source_snapshot_hash": state.source_snapshot_hash,
            "knowledge_snapshot_hash": state.knowledge_snapshot_hash,
            "state_hash": stable_hash(state_document),
            "trace_hash": stable_hash(trace_document),
            "trace_sha256": sha256(trace_text.encode("utf-8")).hexdigest(),
            "trace_event_count": len(trace.events),
            "event_ids": [event.event_id for event in trace.events],
            "state": state_document,
            "trace": trace_document,
        }
        self._atomic_write(
            checkpoint_path,
            json.dumps(document, ensure_ascii=False, sort_keys=True, separators=(",", ":")) + "\n",
        )
        self._fail("after_checkpoint_replace")
        self._project_trace(trace_path, trace)
        self._fail("after_trace_projection")
        return checkpoint_path, trace_path

    def load(
        self,
        *,
        run_id: str,
        config: HarnessConfig,
        task_hash: str,
    ) -> tuple[AgentState, ProcessTrace]:
        checkpoint_path, trace_path = self.paths_for(run_id)
        try:
            raw_checkpoint = json.loads(checkpoint_path.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise CheckpointIntegrityError("checkpoint is unavailable") from exc
        if not isinstance(raw_checkpoint, dict):
            raise CheckpointIntegrityError("checkpoint must be a JSON object")
        try:
            require_supported_schema(str(raw_checkpoint.get("schema_version", "")))
            state = AgentState.from_dict(dict(raw_checkpoint["state"]))
            raw_trace = sanitize_trace_value(dict(raw_checkpoint["trace"]))
            trace = ProcessTrace.from_dict(raw_trace)
        except (KeyError, TypeError, ValueError, TraceSanitizationError) as exc:
            raise CheckpointIntegrityError("checkpoint has an unsupported schema") from exc
        if stable_hash(raw_trace) != str(raw_checkpoint.get("trace_hash", "")):
            raise CheckpointIntegrityError("checkpoint trace hash does not match event batch")
        if stable_hash(raw_checkpoint["state"]) != str(raw_checkpoint.get("state_hash", "")):
            raise CheckpointIntegrityError("checkpoint state hash does not match state payload")
        trace_text = trace.to_jsonl()
        if sha256(trace_text.encode("utf-8")).hexdigest() != str(
            raw_checkpoint.get("trace_sha256", "")
        ):
            raise CheckpointIntegrityError("checkpoint JSONL projection hash does not match event batch")
        event_ids = [event.event_id for event in trace.events]
        if (
            len(event_ids) != len(set(event_ids))
            or event_ids != list(raw_checkpoint.get("event_ids", []))
            or len(event_ids) != int(raw_checkpoint.get("trace_event_count", -1))
        ):
            raise CheckpointIntegrityError("checkpoint event batch is incomplete or duplicated")
        if (
            raw_checkpoint.get("run_id") != run_id
            or state.run_id != run_id
            or state.config_hash != config.content_hash()
            or raw_checkpoint.get("config_hash") != config.content_hash()
            or state.task_hash != task_hash
            or state.source_snapshot_hash != config.source_snapshot_hash
            or state.knowledge_snapshot_hash != config.knowledge_snapshot_hash
            or raw_checkpoint.get("source_snapshot_hash") != config.source_snapshot_hash
            or raw_checkpoint.get("knowledge_snapshot_hash") != config.knowledge_snapshot_hash
        ):
            raise CheckpointIntegrityError("checkpoint configuration, task, or snapshot hash mismatch")
        self._validate_pair(state, trace)
        # The projection is a recoverable cache: checkpoint content remains the
        # authoritative batch if a crash happened before or during this write.
        self._project_trace(trace_path, trace)
        return state, trace

    @staticmethod
    def _validate_pair(state: AgentState, trace: ProcessTrace) -> None:
        if (
            state.run_id != trace.run_id
            or state.task_id != trace.task_id
            or state.condition_id != trace.condition_id
            or state.config_hash != trace.config_hash
            or state.source_snapshot_hash != trace.source_snapshot_hash
            or state.knowledge_snapshot_hash != trace.knowledge_snapshot_hash
        ):
            raise CheckpointIntegrityError("checkpoint state and trace metadata differ")

    @staticmethod
    def _atomic_write(path: Path, content: str) -> None:
        path.parent.mkdir(parents=True, exist_ok=True)
        temporary = path.with_name(".{}.{}.tmp".format(path.name, uuid.uuid4().hex))
        try:
            with temporary.open("w", encoding="utf-8", newline="\n") as handle:
                handle.write(content)
                handle.flush()
                os.fsync(handle.fileno())
            for attempt in range(3):
                try:
                    os.replace(temporary, path)
                    break
                except PermissionError as exc:
                    error_code = getattr(exc, "winerror", None) or exc.errno
                    if error_code not in {5, 13} or attempt == 2:
                        raise
                    time.sleep(0.01 * (attempt + 1))
        finally:
            if temporary.exists():
                temporary.unlink()

    def _project_trace(self, trace_path: Path, trace: ProcessTrace) -> None:
        """Rebuild JSONL in deterministic event-id order without duplicating records."""

        unique: dict[str, TraceEvent] = {}
        for event in trace.events:
            if event.event_id in unique:
                raise CheckpointIntegrityError("trace event batch contains duplicate event ids")
            unique[event.event_id] = event
        lines = [
            json.dumps(event.to_dict(), ensure_ascii=False, sort_keys=True, separators=(",", ":"))
            for event in unique.values()
        ]
        self._atomic_write(trace_path, "{}\n".format("\n".join(lines)) if lines else "")

    def _fail(self, point: str) -> None:
        if self._failure_hook is not None:
            try:
                self._failure_hook(point)
            except Exception as exc:
                raise CheckpointInterrupted(str(exc)) from exc

