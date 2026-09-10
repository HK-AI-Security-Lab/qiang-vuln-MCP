"""End-to-end Joern/MCP/agent acceptance for UserIAM case-001 and case-002."""

from __future__ import annotations

import json
import shutil
import subprocess
import tempfile
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter
from typing import Any

from code_knowledge.joern import DockerJoernProvider, SubprocessDockerJoernRunner
from code_knowledge.security_contracts import IndexRequest, SecurityConclusion
from execution_audit import (
    DurableAuditJournal,
    ExecutionEnvelope,
    summarize_event_journals,
    verify_event_journal,
)
from security_agent import (
    LocalServiceToolGateway,
    SecurityAgentRunner,
    SecurityAgentTask,
    ToolCall,
)
from security_code_mcp import SecurityCodeMcpService, SecurityMcpContext


class UserIAMSecurityBackend:
    """Deterministic acceptance backend that still chooses tools from observations."""

    def decide(self, state):
        if not state.steps:
            return ToolCall("find_symbols", {"pattern": "OnRemoteRequest", "max_results": 10})
        latest = state.steps[-1].response
        if not latest.get("ok"):
            return SecurityConclusion(
                verdict="inconclusive",
                rationale="A required code-intelligence tool failed: {}".format(latest.get("error")),
                evidence_ids=state.evidence_ids,
            )
        if state.steps[-1].action.name == "find_symbols":
            evidence = latest.get("result", {}).get("evidence", [])
            if not evidence:
                return SecurityConclusion(
                    verdict="inconclusive",
                    rationale="Joern did not locate OnRemoteRequest.",
                    evidence_ids=state.evidence_ids,
                )
            symbol = evidence[0].get("data", {}).get("full_name") or evidence[0].get("summary")
            return ToolCall(
                "get_control_flow",
                {"symbol": symbol, "max_results": 200, "max_depth": 8},
            )
        flow_evidence = latest.get("result", {}).get("evidence", [])
        code = "\n".join(
            str(item.get("data", {}).get("code", ""))
            for item in flow_evidence
            if isinstance(item, dict)
        )
        has_token_read = "ReadInterfaceToken" in code
        has_descriptor = "GetDescriptor" in code
        has_rejecting_guard = any(
            marker in code
            for marker in ("descripter != remoteDescripter", "<operator>.notEquals", "return FAIL")
        )
        if has_token_read and has_descriptor and has_rejecting_guard:
            return SecurityConclusion(
                verdict="protected",
                rationale="The control flow reads and compares the interface descriptor before dispatch.",
                evidence_ids=state.evidence_ids,
            )
        return SecurityConclusion(
            verdict="vulnerable",
            rationale="The recognized request dispatch is not preceded by an interface-token rejection guard.",
            evidence_ids=state.evidence_ids,
        )


def _run(
    command: list[str],
    cwd: Path,
    *,
    audit_journal: DurableAuditJournal | None = None,
) -> str:
    command_input = {
        "argv": command,
        "cwd": str(cwd),
        "timeout_seconds": 120,
    }
    operation = "{}.{}".format(Path(command[0]).name, command[1] if len(command) > 1 else "command")
    started_at = datetime.now(timezone.utc).isoformat()
    started = perf_counter()
    metadata = {"runtime": "host", "tool": Path(command[0]).name}
    if audit_journal is not None:
        audit_journal.append(
            "external.command.started",
            {"operation": operation},
            envelope=ExecutionEnvelope.create(
                component="external_command",
                operation=operation,
                status="started",
                input_value=command_input,
                started_at=started_at,
                metadata=metadata,
            ),
        )
    try:
        completed = subprocess.run(
            command,
            cwd=str(cwd),
            check=False,
            capture_output=True,
            text=True,
            timeout=120,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        if audit_journal is not None:
            audit_journal.append(
                "external.command.failed",
                {"operation": operation},
                envelope=ExecutionEnvelope.create(
                    component="external_command",
                    operation=operation,
                    status="error",
                    input_value=command_input,
                    output_value=None,
                    error=exc,
                    started_at=started_at,
                    ended_at=datetime.now(timezone.utc).isoformat(),
                    duration_ms=round((perf_counter() - started) * 1000, 3),
                    metadata=metadata,
                ),
            )
        raise RuntimeError("command failed: {}".format(exc)) from exc
    output = {
        "returncode": completed.returncode,
        "stdout": completed.stdout,
        "stderr": completed.stderr,
    }
    if audit_journal is not None:
        audit_journal.append(
            "external.command.completed" if completed.returncode == 0 else "external.command.failed",
            {"operation": operation, "returncode": completed.returncode},
            envelope=ExecutionEnvelope.create(
                component="external_command",
                operation=operation,
                status="ok" if completed.returncode == 0 else "error",
                input_value=command_input,
                output_value=output,
                error=(
                    None
                    if completed.returncode == 0
                    else {
                        "type": "NonZeroExit",
                        "message": completed.stderr.strip() or "command failed",
                    }
                ),
                started_at=started_at,
                ended_at=datetime.now(timezone.utc).isoformat(),
                duration_ms=round((perf_counter() - started) * 1000, 3),
                metadata=metadata,
            ),
        )
    if completed.returncode:
        raise RuntimeError(completed.stderr.strip() or "command failed")
    return completed.stdout.strip()


def _materialize_repo(
    source: Path,
    destination: Path,
    *,
    audit_journal: DurableAuditJournal | None = None,
) -> str:
    destination.mkdir(parents=True, exist_ok=False)
    target = destination / "query_callback_stub.cpp"
    shutil.copyfile(source, target)
    _run(["git", "init", "--quiet"], destination, audit_journal=audit_journal)
    _run(
        ["git", "add", "query_callback_stub.cpp"],
        destination,
        audit_journal=audit_journal,
    )
    _run(
        [
            "git",
            "-c",
            "user.name=Security Acceptance",
            "-c",
            "user.email=security-acceptance@example.invalid",
            "commit",
            "--quiet",
            "-m",
            "materialize immutable UserIAM sample",
        ],
        destination,
        audit_journal=audit_journal,
    )
    return _run(
        ["git", "rev-parse", "HEAD"],
        destination,
        audit_journal=audit_journal,
    )


def run_single_file_acceptance(
    *,
    dataset_root: str | Path,
    output_root: str | Path,
    provider: DockerJoernProvider | None = None,
) -> dict[str, Any]:
    dataset = Path(dataset_root)
    output = Path(output_root)
    output.mkdir(parents=True, exist_ok=True)
    external_journal_path = output / "event-journals" / "single-file-external-commands.jsonl"
    external_journal = DurableAuditJournal(
        external_journal_path,
        task_id="useriam-single-file-external-commands",
    )
    if provider is None:
        provider = DockerJoernProvider(
            output / "joern-indexes",
            runner=SubprocessDockerJoernRunner(audit_journal=external_journal),
        )
    else:
        provider_runner = getattr(provider, "runner", None)
        if (
            isinstance(provider_runner, SubprocessDockerJoernRunner)
            and provider_runner.audit_journal is None
        ):
            provider_runner.audit_journal = external_journal
    cases = [json.loads(line) for line in (dataset / "agent_visible" / "cases.jsonl").read_text(
        encoding="utf-8"
    ).splitlines() if line.strip()][:2]
    results: list[dict[str, Any]] = []
    with tempfile.TemporaryDirectory(prefix="useriam-security-", dir=str(output)) as temporary:
        work = Path(temporary)
        for case in cases:
            repository = work / case["case_id"]
            commit = _materialize_repo(
                dataset / "agent_visible" / case["source_path"],
                repository,
                audit_journal=external_journal,
            )
            manifest = provider.index(
                IndexRequest(repository_root=str(repository), expected_commit=commit)
            )
            context = SecurityMcpContext(
                run_id=case["case_id"], index_id=manifest.index_id, tool_budget=8
            )
            service = SecurityCodeMcpService(
                provider=provider,
                contexts={(context.run_id, context.index_id): context},
            )
            event_journal_path = output / "event-journals" / "{}.jsonl".format(
                case["case_id"]
            )
            event_journal = DurableAuditJournal(
                event_journal_path,
                task_id=case["case_id"],
            )
            run = SecurityAgentRunner(
                gateway=LocalServiceToolGateway(
                    service, context, name="dig-security-code-mcp"
                ),
                backend=UserIAMSecurityBackend(),
                audit_journal=event_journal,
            ).run(
                SecurityAgentTask(
                    task_id=case["case_id"], instruction=case["task"], max_steps=6
                )
            )
            results.append(
                {
                    "case_id": case["case_id"],
                    "index_id": manifest.index_id,
                    "source_commit": commit,
                    "agent_result": run.to_dict(),
                    "event_journal_path": event_journal_path.relative_to(output).as_posix(),
                    "event_journal_trace_id": event_journal.trace_id,
                    "event_journal_verified": verify_event_journal(event_journal_path),
                }
            )

    labels = {
        row["case_id"]: row["verdict"]
        for row in (
            json.loads(line)
            for line in (dataset / "ground_truth_only" / "ground_truth.jsonl").read_text(
                encoding="utf-8"
            ).splitlines()
            if line.strip()
        )
    }
    for result in results:
        actual = result["agent_result"]["conclusion"]["verdict"]
        expected = labels[result["case_id"]]
        normalized = "not_vulnerable" if actual == "protected" else actual
        result["expected_verdict"] = expected
        result["passed"] = normalized == expected
    analysis_summary_path = output / "audit-analysis-summary.json"
    analysis_summary = summarize_event_journals(
        [
            external_journal_path,
            *(output / result["event_journal_path"] for result in results),
        ]
    )
    analysis_summary_path.write_text(
        json.dumps(analysis_summary, ensure_ascii=False, sort_keys=True, indent=2)
        + chr(10),
        encoding="utf-8",
    )
    report = {
        "passed": all(result["passed"] for result in results),
        "case_count": len(results),
        "audit_analysis_summary_path": analysis_summary_path.relative_to(output).as_posix(),
        "audit_analysis": {
            "failure_count": analysis_summary["failure_count"],
            "failures_by_category": analysis_summary["failures_by_category"],
            "signals_by_type": analysis_summary["signals_by_type"],
        },
        "external_command_journal_path": external_journal_path.relative_to(output).as_posix(),
        "external_command_journal_trace_id": external_journal.trace_id,
        "external_command_journal_verified": verify_event_journal(external_journal_path),
        "results": results,
    }
    (output / "single-file-report.json").write_text(
        json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
        encoding="utf-8",
    )
    return report
