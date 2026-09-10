from __future__ import annotations

import os

from execution_audit import DurableAuditJournal, read_event_journal, verify_event_journal


def test_journal_fsyncs_redacts_credentials_and_repairs_only_partial_tail(
    tmp_path, monkeypatch
) -> None:
    fsync_calls: list[int] = []
    real_fsync = os.fsync

    def recording_fsync(descriptor: int) -> None:
        fsync_calls.append(descriptor)
        real_fsync(descriptor)

    monkeypatch.setattr(os, "fsync", recording_fsync)
    assert not verify_event_journal(tmp_path / "missing.jsonl")
    path = tmp_path / "events.jsonl"
    journal = DurableAuditJournal(path, task_id="case-1", trace_id="trace-1")
    journal.append(
        "sample.started",
        {"api_key": "must-not-be-recorded", "interface_token": "security-evidence"},
    )
    journal.append("sample.completed", {"ok": True})

    assert len(fsync_calls) == 2
    assert verify_event_journal(path)
    events = read_event_journal(path)
    assert events[0]["payload"]["api_key"] == "[REDACTED]"
    assert events[0]["payload"]["interface_token"] == "security-evidence"
    assert events[1]["previous_event_hash"] == events[0]["event_hash"]

    with path.open("ab") as handle:
        handle.write(b'{"schema_version":"1.0"')
    reopened = DurableAuditJournal(path, task_id="case-1", trace_id="trace-2")
    reopened.append("sample.after_recovery", {"ok": True})

    assert verify_event_journal(path)
    recovered = read_event_journal(path)
    assert [event["event_type"] for event in recovered[-2:]] == [
        "audit.journal.recovered",
        "sample.after_recovery",
    ]
    assert recovered[-2]["payload"]["discarded_incomplete_tail_bytes"] > 0
