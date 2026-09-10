"""Durable bridge from analyzer evidence to downstream Harness objects."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from threading import RLock
from typing import Any, Iterable, Mapping

from .protocol import validate_evidence, validate_tool_result


EVIDENCE_REFERENCE_SCHEMA_VERSION = "1.0"
EVIDENCE_REGISTRY_SCHEMA_VERSION = "1.0"
REFERENCE_ROLES = frozenset({"context", "supports", "refutes"})


class EvidenceRegistryError(ValueError):
    """Evidence could not be validated or safely added to a registry."""


def _canonical_json(value: Any) -> str:
    return json.dumps(
        value,
        ensure_ascii=False,
        sort_keys=True,
        separators=(",", ":"),
        allow_nan=False,
    )


def _content_hash(value: Any) -> str:
    return sha256(_canonical_json(value).encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class EvidenceReference:
    """A downstream-safe reference to one DIG analyzer evidence item.

    ``role`` is supplied by the downstream consumer. DIG stores it but does
    not infer whether evidence supports or refutes a Finding.
    """

    evidence_id: str
    service: str
    kind: str
    role: str = "context"
    snapshot_id: str = ""
    schema_version: str = EVIDENCE_REFERENCE_SCHEMA_VERSION

    def __post_init__(self) -> None:
        for name in ("evidence_id", "service", "kind"):
            if not str(getattr(self, name)).strip():
                raise EvidenceRegistryError("EvidenceReference {} is required".format(name))
        if self.role not in REFERENCE_ROLES:
            raise EvidenceRegistryError("unsupported evidence reference role: {}".format(self.role))
        if str(self.schema_version).split(".", 1)[0] != "1":
            raise EvidenceRegistryError(
                "unsupported EvidenceReference schema_version: {}".format(
                    self.schema_version
                )
            )

    @classmethod
    def from_evidence(
        cls,
        evidence: Mapping[str, Any],
        *,
        service: str,
        role: str = "context",
    ) -> "EvidenceReference":
        validate_evidence(evidence)
        snapshot_id = str(
            evidence.get("index_id")
            or evidence.get("snapshot_id")
            or evidence.get("provenance", {}).get("index_id", "")
        )
        return cls(
            evidence_id=str(evidence["evidence_id"]),
            service=str(service),
            kind=str(evidence["kind"]),
            role=str(role),
            snapshot_id=snapshot_id,
        )

    def to_dict(self) -> dict[str, str]:
        return {
            "schema_version": self.schema_version,
            "evidence_id": self.evidence_id,
            "service": self.service,
            "kind": self.kind,
            "role": self.role,
            "snapshot_id": self.snapshot_id,
        }

    @classmethod
    def from_dict(cls, value: Mapping[str, Any]) -> "EvidenceReference":
        return cls(
            evidence_id=str(value["evidence_id"]),
            service=str(value["service"]),
            kind=str(value["kind"]),
            role=str(value.get("role", "context")),
            snapshot_id=str(value.get("snapshot_id", "")),
            schema_version=str(value.get("schema_version", "")),
        )


class EvidenceRegistry:
    """Append-only run-level storage for validated analyzer evidence.

    Evidence is deduplicated by ``evidence_id``. Reusing an ID for different
    content is rejected instead of silently replacing the original record.
    """

    def __init__(self, path: str | Path) -> None:
        self.path = Path(path)
        self._lock = RLock()
        self._hashes: dict[str, str] = {}
        self._evidence: dict[str, dict[str, Any]] = {}
        self._services: dict[str, str] = {}
        self._load()

    def _load(self) -> None:
        if not self.path.is_file():
            return
        for line_number, line in enumerate(
            self.path.read_text(encoding="utf-8").splitlines(), start=1
        ):
            if not line.strip():
                continue
            try:
                record = json.loads(line)
                if record.get("schema_version") != EVIDENCE_REGISTRY_SCHEMA_VERSION:
                    raise EvidenceRegistryError("unsupported registry schema version")
                evidence = dict(record["evidence"])
                validate_evidence(evidence)
                evidence_id = str(evidence["evidence_id"])
                digest = _content_hash(evidence)
                if digest != record.get("evidence_sha256"):
                    raise EvidenceRegistryError("evidence hash mismatch")
                previous = self._hashes.get(evidence_id)
                if previous is not None and previous != digest:
                    raise EvidenceRegistryError("evidence ID maps to different content")
                self._hashes[evidence_id] = digest
                self._evidence[evidence_id] = evidence
                self._services[evidence_id] = str(record["service"])
            except Exception as exc:
                if isinstance(exc, EvidenceRegistryError):
                    raise EvidenceRegistryError(
                        "invalid evidence registry record at line {}: {}".format(
                            line_number, exc
                        )
                    ) from exc
                raise EvidenceRegistryError(
                    "invalid evidence registry JSON at line {}".format(line_number)
                ) from exc

    def record(
        self,
        evidence: Mapping[str, Any],
        *,
        service: str,
        role: str = "context",
    ) -> EvidenceReference:
        value = dict(evidence)
        validate_evidence(value)
        reference = EvidenceReference.from_evidence(value, service=service, role=role)
        digest = _content_hash(value)
        with self._lock:
            previous = self._hashes.get(reference.evidence_id)
            if previous is not None:
                if previous != digest:
                    raise EvidenceRegistryError(
                        "evidence_id {} maps to different content".format(
                            reference.evidence_id
                        )
                    )
                return reference
            record = {
                "schema_version": EVIDENCE_REGISTRY_SCHEMA_VERSION,
                "recorded_at": datetime.now(timezone.utc).isoformat(),
                "service": str(service),
                "evidence_sha256": digest,
                "evidence": value,
            }
            encoded = (_canonical_json(record) + "\n").encode("utf-8")
            self.path.parent.mkdir(parents=True, exist_ok=True)
            with self.path.open("ab") as handle:
                handle.write(encoded)
                handle.flush()
                os.fsync(handle.fileno())
            self._hashes[reference.evidence_id] = digest
            self._evidence[reference.evidence_id] = value
            self._services[reference.evidence_id] = str(service)
        return reference

    def record_tool_result(
        self,
        response: Mapping[str, Any],
        *,
        service: str,
        role: str = "context",
    ) -> tuple[EvidenceReference, ...]:
        validate_tool_result(response)
        if not response["ok"] or not isinstance(response.get("result"), Mapping):
            return ()
        raw = response["result"].get("evidence", ())
        if not isinstance(raw, (list, tuple)):
            raise EvidenceRegistryError("tool result evidence must be an array")
        return tuple(
            self.record(item, service=service, role=role)
            for item in raw
            if isinstance(item, Mapping)
        )

    def ingest_audit_journal(
        self,
        path: str | Path,
        *,
        service: str,
        role: str = "context",
    ) -> tuple[EvidenceReference, ...]:
        """Import complete MCP responses from one verified DIG audit journal."""

        try:
            from execution_audit import read_event_journal
        except ImportError as exc:
            raise EvidenceRegistryError(
                "journal ingestion requires the execution_audit package"
            ) from exc
        references: list[EvidenceReference] = []
        for event in read_event_journal(path):
            execution = event.get("execution")
            if not isinstance(execution, Mapping) or execution.get("status") != "ok":
                continue
            output = execution.get("output")
            if not isinstance(output, Mapping) or output.get("truncated") is True:
                continue
            snapshot = output.get("snapshot")
            if not isinstance(snapshot, Mapping):
                continue
            try:
                references.extend(
                    self.record_tool_result(snapshot, service=service, role=role)
                )
            except Exception:
                # Non-tool and older journal events are valid inputs but do not
                # contribute evidence to this registry.
                continue
        return _deduplicated(references)

    def get(self, evidence_id: str) -> dict[str, Any]:
        try:
            return dict(self._evidence[str(evidence_id)])
        except KeyError as exc:
            raise KeyError(str(evidence_id)) from exc

    def reference(self, evidence_id: str, *, role: str = "context") -> EvidenceReference:
        value = self.get(evidence_id)
        return EvidenceReference.from_evidence(
            value,
            service=self._services[str(evidence_id)],
            role=role,
        )

    def __len__(self) -> int:
        return len(self._evidence)


def _deduplicated(
    references: Iterable[EvidenceReference],
) -> tuple[EvidenceReference, ...]:
    result: list[EvidenceReference] = []
    seen: set[tuple[str, str]] = set()
    for reference in references:
        key = (reference.evidence_id, reference.role)
        if key not in seen:
            seen.add(key)
            result.append(reference)
    return tuple(result)
