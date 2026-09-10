"""Auditable operational runbooks derived from durable execution failures."""

from __future__ import annotations

import hashlib
import json
import platform as platform_module
import re
from dataclasses import asdict, dataclass, replace
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterable, Mapping, Protocol, Sequence, runtime_checkable

from .analysis import classify_failure_event
from .journal import DurableAuditJournal, read_event_journal


RUNBOOK_SCHEMA_VERSION = "1.0"
RUNBOOK_STATES = ("candidate", "verified", "active", "retired")
_ALLOWED_TRANSITIONS = {
    "candidate": frozenset({"verified", "retired"}),
    "verified": frozenset({"active", "retired"}),
    "active": frozenset({"retired"}),
    "retired": frozenset(),
}
_WINDOWS_PATH_RE = re.compile(r"(?i)\b[a-z]:\\(?:[^\s:]+\\)*[^\s:]*")
_UNIX_PATH_RE = re.compile(r"(?<!\w)/(?:[^\s/]+/)+[^\s:]*")
_UUID_RE = re.compile(r"(?i)\b[0-9a-f]{8}-[0-9a-f-]{27,36}\b")
_HEX_RE = re.compile(r"(?i)\b0x[0-9a-f]+\b|\b[0-9a-f]{16,}\b")
_IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
_LONG_NUMBER_RE = re.compile(r"\b\d{5,}\b")
_ERROR_CODE_RE = re.compile(r"(?i)(?:error|code|status|failed|failure)[^0-9]{0,24}(\d{3,6})\b")
_TOKEN_RE = re.compile(r"[a-z0-9_.+-]+", re.I)


def _stable_hash(value: Mapping[str, Any]) -> str:
    return hashlib.sha256(
        json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    ).hexdigest()


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def normalize_error_message(message: str) -> str:
    value = str(message or "").strip().lower()
    for pattern, replacement in (
        (_WINDOWS_PATH_RE, "<path>"),
        (_UNIX_PATH_RE, "<path>"),
        (_UUID_RE, "<uuid>"),
        (_HEX_RE, "<hex>"),
        (_IP_RE, "<ip>"),
        (_LONG_NUMBER_RE, "<num>"),
    ):
        value = pattern.sub(replacement, value)
    return re.sub(r"\s+", " ", value)[:1000]


def _detected_code(explicit: str, message: str) -> str:
    if str(explicit or "").strip():
        return str(explicit).strip().lower()[:128]
    match = _ERROR_CODE_RE.search(message)
    return match.group(1) if match else ""


def _event_error(event: Mapping[str, Any]) -> tuple[str, str, str]:
    execution = _mapping(event.get("execution"))
    error = _mapping(execution.get("error"))
    error_type = str(error.get("type", ""))
    message = str(error.get("message", ""))
    code = str(error.get("code", ""))
    output = _mapping(_mapping(execution.get("output")).get("snapshot"))
    output_error = _mapping(output.get("error"))
    if not code:
        code = str(output_error.get("code", ""))
    if not message:
        message = str(output_error.get("message", ""))
    if not error_type and output_error:
        error_type = "OperationError"
    return error_type, code, message


@dataclass(frozen=True)
class FailureFingerprint:
    fingerprint_id: str
    platform: str
    component: str
    category: str
    code: str
    error_type: str
    message_template: str
    operation: str
    retryable: bool | None

    @classmethod
    def create(
        cls,
        *,
        component: str,
        operation: str,
        message: str,
        category: str = "unknown",
        code: str = "",
        error_type: str = "",
        platform: str = "",
        retryable: bool | None = None,
    ) -> "FailureFingerprint":
        identity = {
            "platform": str(platform or platform_module.system()).strip().lower(),
            "component": str(component or "unknown").strip().lower(),
            "category": str(category or "unknown").strip().lower(),
            "code": _detected_code(code, message),
            "error_type": str(error_type or "").strip().lower(),
            "message_template": normalize_error_message(message),
        }
        return cls(
            fingerprint_id="failure_" + _stable_hash(identity),
            operation=str(operation or "unknown").strip()[:256],
            retryable=retryable,
            **identity,
        )

    @classmethod
    def from_event(cls, event: Mapping[str, Any]) -> "FailureFingerprint | None":
        attribution = classify_failure_event(event)
        if attribution is None:
            return None
        execution = _mapping(event.get("execution"))
        metadata = _mapping(execution.get("metadata"))
        error_type, explicit_code, message = _event_error(event)
        return cls.create(
            component=attribution.component or str(execution.get("component", "unknown")),
            operation=str(execution.get("operation", event.get("event_type", "unknown"))),
            message=message or attribution.summary,
            category=attribution.category,
            code=explicit_code or attribution.code,
            error_type=error_type,
            platform=str(metadata.get("platform", "")),
            retryable=attribution.retryable,
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "FailureFingerprint":
        retryable = value.get("retryable")
        return cls(
            fingerprint_id=str(value["fingerprint_id"]),
            platform=str(value.get("platform", "")),
            component=str(value.get("component", "unknown")),
            category=str(value.get("category", "unknown")),
            code=str(value.get("code", "")),
            error_type=str(value.get("error_type", "")),
            message_template=str(value.get("message_template", "")),
            operation=str(value.get("operation", "unknown")),
            retryable=retryable if isinstance(retryable, bool) else None,
        )

    def query_text(self) -> str:
        return " ".join(
            item for item in (
                self.platform,
                self.component,
                self.category,
                self.code,
                self.error_type,
                self.message_template,
            ) if item
        )


@dataclass(frozen=True)
class RunbookLifecyclePolicy:
    min_occurrences_to_verify: int = 3
    min_distinct_traces_to_verify: int = 2
    min_recovery_attempts_to_verify: int = 2
    min_recovery_success_rate: float = 0.8
    max_consecutive_recovery_failures: int = 3
    auto_verify: bool = True
    auto_retire: bool = True

    def __post_init__(self) -> None:
        for name in (
            "min_occurrences_to_verify",
            "min_distinct_traces_to_verify",
            "min_recovery_attempts_to_verify",
            "max_consecutive_recovery_failures",
        ):
            if type(getattr(self, name)) is not int or getattr(self, name) < 1:
                raise ValueError("{} must be a positive integer".format(name))
        if not 0.0 <= self.min_recovery_success_rate <= 1.0:
            raise ValueError("min_recovery_success_rate must be between zero and one")


@dataclass(frozen=True)
class OperationalRunbook:
    runbook_id: str
    fingerprint: FailureFingerprint
    state: str
    title: str
    recommended_actions: tuple[str, ...]
    forbidden_actions: tuple[str, ...]
    occurrence_count: int
    trace_ids: tuple[str, ...]
    source_event_ids: tuple[str, ...]
    recovery_attempts: int
    recovery_successes: int
    consecutive_recovery_failures: int
    created_at: str
    updated_at: str
    verified_at: str = ""
    activated_at: str = ""
    retired_at: str = ""
    expires_at: str = ""
    actor: str = ""
    reason: str = ""
    revision: int = 1
    schema_version: str = RUNBOOK_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if self.state not in RUNBOOK_STATES:
            raise ValueError("unsupported runbook state")

    @property
    def recovery_success_rate(self) -> float | None:
        return (
            None
            if not self.recovery_attempts
            else self.recovery_successes / self.recovery_attempts
        )

    def to_dict(self) -> dict[str, Any]:
        value = asdict(self)
        value["fingerprint"] = self.fingerprint.to_dict()
        value["recovery_success_rate"] = self.recovery_success_rate
        return value

    def to_markdown(self) -> str:
        actions = "\n".join("- " + item for item in self.recommended_actions)
        forbidden = "\n".join("- " + item for item in self.forbidden_actions)
        return """---
title: {title}
document_type: operational_runbook
runbook_id: {runbook_id}
lifecycle_state: {state}
platform: {platform}
component: {component}
error_code: {code}
---
# {title}

## Match

- Fingerprint: {fingerprint_id}
- Category: {category}
- Error type: {error_type}
- Message template: {message}

## Recommended actions

{actions}

## Forbidden actions

{forbidden}
""".format(
            title=self.title,
            runbook_id=self.runbook_id,
            state=self.state,
            platform=self.fingerprint.platform,
            component=self.fingerprint.component,
            code=self.fingerprint.code,
            fingerprint_id=self.fingerprint.fingerprint_id,
            category=self.fingerprint.category,
            error_type=self.fingerprint.error_type,
            message=self.fingerprint.message_template,
            actions=actions or "- No approved recovery action.",
            forbidden=forbidden or "- None recorded.",
        )


@dataclass(frozen=True)
class RunbookMatch:
    runbook: OperationalRunbook
    score: float
    rule_id: str

    def to_hint(
        self,
        *,
        repeated_failure_count: int = 1,
        retry_suppressed: bool = False,
    ) -> dict[str, Any]:
        return {
            "schema_version": RUNBOOK_SCHEMA_VERSION,
            "matched": True,
            "runbook_id": self.runbook.runbook_id,
            "runbook_state": self.runbook.state,
            "match_score": round(self.score, 4),
            "match_rule": self.rule_id,
            "recommended_actions": list(self.runbook.recommended_actions),
            "forbidden_actions": list(self.runbook.forbidden_actions),
            "requires_user_approval": any(
                marker in action.lower()
                for action in self.runbook.recommended_actions
                for marker in ("escalat", "approval", "提权", "批准")
            ),
            "repeated_failure_count": repeated_failure_count,
            "retry_suppressed": retry_suppressed,
            "fingerprint_id": self.runbook.fingerprint.fingerprint_id,
        }


class RunbookRegistry:
    """Append-only candidate, verification, activation, and retirement registry."""

    def __init__(
        self,
        path: str | Path,
        *,
        policy: RunbookLifecyclePolicy | None = None,
    ) -> None:
        self.path = Path(path)
        self.policy = policy or RunbookLifecyclePolicy()
        self._journal = DurableAuditJournal(
            self.path,
            task_id="dig-operational-runbooks",
            enable_realtime_analysis=False,
        )

    def _rebuild(self) -> dict[str, OperationalRunbook]:
        records: dict[str, OperationalRunbook] = {}
        for event in read_event_journal(self.path):
            payload = _mapping(event.get("payload"))
            kind = str(event.get("event_type", ""))
            runbook_id = str(payload.get("runbook_id", ""))
            if kind == "runbook.candidate.observed":
                fingerprint = FailureFingerprint.from_dict(
                    _mapping(payload.get("fingerprint"))
                )
                source_event_id = str(payload.get("source_event_id", ""))
                trace_id = str(payload.get("trace_id", ""))
                current = records.get(runbook_id)
                if current is None:
                    records[runbook_id] = OperationalRunbook(
                        runbook_id=runbook_id,
                        fingerprint=fingerprint,
                        state="candidate",
                        title=str(payload.get("title", "")) or "Operational failure {}".format(
                            fingerprint.code or fingerprint.error_type or fingerprint.component
                        ),
                        recommended_actions=tuple(
                            str(value) for value in payload.get("recommended_actions", ())
                        ),
                        forbidden_actions=tuple(
                            str(value) for value in payload.get("forbidden_actions", ())
                        ),
                        occurrence_count=1,
                        trace_ids=(trace_id,) if trace_id else (),
                        source_event_ids=(source_event_id,) if source_event_id else (),
                        recovery_attempts=0,
                        recovery_successes=0,
                        consecutive_recovery_failures=0,
                        created_at=str(event.get("recorded_at", "")),
                        updated_at=str(event.get("recorded_at", "")),
                        expires_at=str(payload.get("expires_at", "")),
                    )
                elif source_event_id and source_event_id not in current.source_event_ids:
                    records[runbook_id] = replace(
                        current,
                        occurrence_count=current.occurrence_count + 1,
                        trace_ids=tuple(sorted(
                            set(current.trace_ids) | ({trace_id} if trace_id else set())
                        )),
                        source_event_ids=current.source_event_ids + (source_event_id,),
                        updated_at=str(event.get("recorded_at", "")),
                        revision=current.revision + 1,
                    )
            elif kind == "runbook.draft.updated" and runbook_id in records:
                current = records[runbook_id]
                records[runbook_id] = replace(
                    current,
                    title=str(payload.get("title", current.title)),
                    recommended_actions=tuple(
                        str(value) for value in payload.get(
                            "recommended_actions", current.recommended_actions
                        )
                    ),
                    forbidden_actions=tuple(
                        str(value) for value in payload.get(
                            "forbidden_actions", current.forbidden_actions
                        )
                    ),
                    expires_at=str(payload.get("expires_at", current.expires_at)),
                    actor=str(payload.get("actor", "")),
                    reason=str(payload.get("reason", "")),
                    updated_at=str(event.get("recorded_at", "")),
                    revision=current.revision + 1,
                )
            elif kind == "runbook.lifecycle.transitioned" and runbook_id in records:
                current = records[runbook_id]
                target = str(payload.get("to_state", ""))
                changes: dict[str, Any] = {
                    "state": target,
                    "actor": str(payload.get("actor", "")),
                    "reason": str(payload.get("reason", "")),
                    "updated_at": str(event.get("recorded_at", "")),
                    "revision": current.revision + 1,
                }
                timestamp_field = {
                    "verified": "verified_at",
                    "active": "activated_at",
                    "retired": "retired_at",
                }.get(target)
                if timestamp_field:
                    changes[timestamp_field] = str(event.get("recorded_at", ""))
                records[runbook_id] = replace(current, **changes)
            elif kind == "runbook.recovery.recorded" and runbook_id in records:
                current = records[runbook_id]
                success = bool(payload.get("success"))
                records[runbook_id] = replace(
                    current,
                    recovery_attempts=current.recovery_attempts + 1,
                    recovery_successes=current.recovery_successes + int(success),
                    consecutive_recovery_failures=(
                        0 if success else current.consecutive_recovery_failures + 1
                    ),
                    updated_at=str(event.get("recorded_at", "")),
                    revision=current.revision + 1,
                )
        return records

    def list(
        self,
        *,
        states: Iterable[str] | None = None,
    ) -> tuple[OperationalRunbook, ...]:
        allowed = set(states) if states is not None else set(RUNBOOK_STATES)
        unknown = allowed - set(RUNBOOK_STATES)
        if unknown:
            raise ValueError("unsupported runbook states")
        return tuple(sorted(
            (value for value in self._rebuild().values() if value.state in allowed),
            key=lambda value: value.runbook_id,
        ))

    def get(self, runbook_id: str) -> OperationalRunbook:
        try:
            return self._rebuild()[runbook_id]
        except KeyError as exc:
            raise KeyError("unknown runbook_id") from exc

    def evaluate_all(self) -> tuple[OperationalRunbook, ...]:
        """Evaluate time- and evidence-based transitions for every record."""
        runbook_ids = tuple(record.runbook_id for record in self.list())
        for runbook_id in runbook_ids:
            self.evaluate_lifecycle(runbook_id)
        return self.list()
    def observe_fingerprint(
        self,
        fingerprint: FailureFingerprint,
        *,
        source_event_id: str,
        trace_id: str = "",
        task_id: str = "",
        title: str = "",
        recommended_actions: Sequence[str] = (),
        forbidden_actions: Sequence[str] = (),
        expires_at: str = "",
    ) -> OperationalRunbook:
        runbook_id = "runbook_" + fingerprint.fingerprint_id.removeprefix("failure_")
        current = self._rebuild().get(runbook_id)
        if current is not None and source_event_id in current.source_event_ids:
            return current
        self._journal.append(
            "runbook.candidate.observed",
            {
                "runbook_id": runbook_id,
                "fingerprint": fingerprint.to_dict(),
                "source_event_id": source_event_id,
                "trace_id": trace_id,
                "source_task_id": task_id,
                "title": title,
                "recommended_actions": list(recommended_actions),
                "forbidden_actions": list(forbidden_actions),
                "expires_at": expires_at,
            },
        )
        self.evaluate_lifecycle(runbook_id)
        return self.get(runbook_id)

    def observe_event(self, event: Mapping[str, Any]) -> OperationalRunbook | None:
        fingerprint = FailureFingerprint.from_event(event)
        if fingerprint is None:
            return None
        source_event_id = str(event.get("event_id", "")) or (
            "event_" + _stable_hash({"event": event})
        )
        return self.observe_fingerprint(
            fingerprint,
            source_event_id=source_event_id,
            trace_id=str(event.get("trace_id", "")),
            task_id=str(event.get("task_id", "")),
        )

    def ingest_journals(self, paths: Iterable[str | Path]) -> dict[str, int]:
        events_seen = 0
        observations = 0
        for path in sorted({Path(value).resolve() for value in paths}):
            if not path.is_file() or path == self.path.resolve():
                continue
            for event in read_event_journal(path):
                events_seen += 1
                if self.observe_event(event) is not None:
                    observations += 1
        return {
            "events_seen": events_seen,
            "failure_observations": observations,
            "runbook_count": len(self.list()),
        }

    def update_draft(
        self,
        runbook_id: str,
        *,
        title: str,
        recommended_actions: Sequence[str],
        forbidden_actions: Sequence[str] = (),
        actor: str,
        reason: str,
        expires_at: str = "",
    ) -> OperationalRunbook:
        current = self.get(runbook_id)
        if current.state == "retired":
            raise ValueError("retired runbook drafts are immutable")
        actions = tuple(
            str(value).strip() for value in recommended_actions if str(value).strip()
        )
        if not title.strip() or not actions or not actor.strip() or not reason.strip():
            raise ValueError("draft update requires title, actions, actor, and reason")
        self._journal.append(
            "runbook.draft.updated",
            {
                "runbook_id": runbook_id,
                "title": title.strip(),
                "recommended_actions": list(actions),
                "forbidden_actions": [
                    str(value).strip()
                    for value in forbidden_actions
                    if str(value).strip()
                ],
                "actor": actor.strip(),
                "reason": reason.strip(),
                "expires_at": expires_at,
            },
        )
        self.evaluate_lifecycle(runbook_id)
        return self.get(runbook_id)

    def transition(
        self,
        runbook_id: str,
        to_state: str,
        *,
        actor: str,
        reason: str,
    ) -> OperationalRunbook:
        current = self.get(runbook_id)
        if to_state not in _ALLOWED_TRANSITIONS[current.state]:
            raise ValueError(
                "invalid runbook transition: {} -> {}".format(current.state, to_state)
            )
        if not actor.strip() or not reason.strip():
            raise ValueError("runbook transition requires actor and reason")
        if to_state in {"verified", "active"} and not current.recommended_actions:
            raise ValueError("runbook must contain a reviewed recovery action")
        if to_state == "active" and not (
            actor.startswith("human:") or actor.startswith("ci:")
        ):
            raise ValueError("activation requires an explicit human: or ci: approval actor")
        self._journal.append(
            "runbook.lifecycle.transitioned",
            {
                "runbook_id": runbook_id,
                "from_state": current.state,
                "to_state": to_state,
                "actor": actor.strip(),
                "reason": reason.strip(),
            },
        )
        return self.get(runbook_id)

    def record_recovery(
        self,
        runbook_id: str,
        *,
        success: bool,
        trace_id: str,
        source_event_id: str = "",
        actor: str = "harness",
        notes: str = "",
    ) -> OperationalRunbook:
        self.get(runbook_id)
        self._journal.append(
            "runbook.recovery.recorded",
            {
                "runbook_id": runbook_id,
                "success": bool(success),
                "trace_id": trace_id,
                "source_event_id": source_event_id,
                "actor": actor,
                "notes": notes[:1000],
            },
        )
        self.evaluate_lifecycle(runbook_id)
        return self.get(runbook_id)

    def evaluate_lifecycle(self, runbook_id: str) -> OperationalRunbook:
        current = self.get(runbook_id)
        rate = current.recovery_success_rate
        policy = self.policy
        if (
            current.state == "candidate"
            and policy.auto_verify
            and bool(current.recommended_actions)
            and current.occurrence_count >= policy.min_occurrences_to_verify
            and len(current.trace_ids) >= policy.min_distinct_traces_to_verify
            and current.recovery_attempts >= policy.min_recovery_attempts_to_verify
            and rate is not None
            and rate >= policy.min_recovery_success_rate
        ):
            current = self.transition(
                runbook_id,
                "verified",
                actor="policy:auto-verify",
                reason="repeat and recovery thresholds satisfied",
            )
        if current.state == "active" and policy.auto_retire:
            expired = False
            if current.expires_at:
                try:
                    expires = datetime.fromisoformat(current.expires_at)
                    if expires.tzinfo is None:
                        expires = expires.replace(tzinfo=timezone.utc)
                    expired = expires <= datetime.now(timezone.utc)
                except ValueError:
                    expired = True
            if (
                expired
                or current.consecutive_recovery_failures
                >= policy.max_consecutive_recovery_failures
            ):
                current = self.transition(
                    runbook_id,
                    "retired",
                    actor="policy:auto-retire",
                    reason=(
                        "runbook applicability expired"
                        if expired
                        else "recovery failed repeatedly"
                    ),
                )
        return current

    def match(self, fingerprint: FailureFingerprint) -> RunbookMatch | None:
        active = self.list(states=("active",))
        for record in active:
            if record.fingerprint.fingerprint_id == fingerprint.fingerprint_id:
                return RunbookMatch(record, 1.0, "runbook.exact_fingerprint.v1")
        query_tokens = set(_TOKEN_RE.findall(fingerprint.query_text().lower()))
        ranked: list[tuple[float, str, OperationalRunbook]] = []
        for record in active:
            candidate = record.fingerprint
            if candidate.platform != fingerprint.platform:
                continue
            if (
                candidate.component != fingerprint.component
                and candidate.code != fingerprint.code
            ):
                continue
            candidate_tokens = set(_TOKEN_RE.findall(candidate.query_text().lower()))
            union = query_tokens | candidate_tokens
            score = len(query_tokens & candidate_tokens) / len(union) if union else 0.0
            if score >= 0.72:
                ranked.append((score, record.runbook_id, record))
        if not ranked:
            return None
        ranked.sort(key=lambda value: (-value[0], value[1]))
        score, _, record = ranked[0]
        return RunbookMatch(record, score, "runbook.token_similarity.v1")

    def active_documents(
        self,
    ) -> tuple[tuple[str, str, Mapping[str, Any]], ...]:
        return tuple(
            (
                "runbooks/{}.md".format(record.runbook_id),
                record.to_markdown(),
                {
                    "document_type": "operational_runbook",
                    "runbook_id": record.runbook_id,
                    "lifecycle_state": record.state,
                    "fingerprint_id": record.fingerprint.fingerprint_id,
                    "platform": record.fingerprint.platform,
                    "component": record.fingerprint.component,
                    "error_code": record.fingerprint.code,
                },
            )
            for record in self.list(states=("active",))
        )


@runtime_checkable
class CandidateSemanticClusterer(Protocol):
    def cluster(
        self,
        candidates: Sequence[OperationalRunbook],
    ) -> Mapping[str, int]:
        """Return runbook_id -> suggested cluster; never mutate lifecycle state."""


class Model2VecHdbscanClusterer:
    """Optional offline semantic grouping; never merges or promotes records."""

    def __init__(
        self,
        *,
        model_name: str = "minishlab/potion-multilingual-128M",
        min_cluster_size: int = 3,
    ) -> None:
        if min_cluster_size < 2:
            raise ValueError("min_cluster_size must be at least two")
        self.model_name = model_name
        self.min_cluster_size = min_cluster_size

    def cluster(
        self,
        candidates: Sequence[OperationalRunbook],
    ) -> Mapping[str, int]:
        try:
            import hdbscan
            from model2vec import StaticModel
        except ImportError as exc:
            raise RuntimeError(
                "semantic runbook clustering requires dig-mcp-gateway[runbook-ml]"
            ) from exc
        if not candidates:
            return {}
        model = StaticModel.from_pretrained(self.model_name)
        embeddings = model.encode(
            [record.fingerprint.query_text() for record in candidates]
        )
        labels = hdbscan.HDBSCAN(
            min_cluster_size=self.min_cluster_size,
            metric="euclidean",
        ).fit_predict(embeddings)
        return {
            record.runbook_id: int(label)
            for record, label in zip(candidates, labels)
        }
