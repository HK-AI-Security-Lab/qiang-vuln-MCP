"""Full-upstream-repository acceptance for the real UserIAM patch pair."""

from __future__ import annotations

import json
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from time import perf_counter
from typing import Any

from code_knowledge.joern import DockerJoernProvider, SubprocessDockerJoernRunner
from code_knowledge.security_contracts import IndexRequest, SecurityConclusion
from document_knowledge_mcp import DocumentKnowledgeMcpService, DocumentMcpContext
from execution_audit import (
    DurableAuditJournal,
    ExecutionEnvelope,
    summarize_event_journals,
    verify_event_journal,
)
from knowledge.documents import HierarchicalDocumentIndex
from security_agent import (
    CompositeToolGateway,
    LocalServiceToolGateway,
    SecurityAgentRunner,
    SecurityAgentTask,
    ToolCall,
    append_decision_trace_jsonl,
)
from security_agent.openai_backend import OpenAIResponsesSecurityBackend
from security_agent.openai_compatible_backend import OpenAICompatibleChatSecurityBackend
from security_code_mcp import SecurityCodeMcpService, SecurityMcpContext


BEFORE_COMMIT = "664eec570e797e20ebed78deb5543c2851a05492"
AFTER_COMMIT = "f599649d62ae7dfc99863c4a48df7023a00ce0fe"
TARGET_PATH = "frameworks/kitsimpl/src/query_callback_stub.cpp"


def _progress(event: dict[str, Any]) -> None:
    print(json.dumps(event, ensure_ascii=False, sort_keys=True), file=sys.stderr, flush=True)


class KnowledgeAwareUserIAMBackend:
    """Deterministic acceptance oracle; decisions still depend on tool observations."""

    def decide(self, state):
        if not state.steps:
            return ToolCall(
                "search_documents",
                {"query": "native IPC receiver interface token validation before dispatch", "top_k": 3},
            )
        latest_step = state.steps[-1]
        latest = latest_step.response
        if not latest.get("ok"):
            return SecurityConclusion(
                verdict="inconclusive",
                rationale="A required investigation tool failed: {}".format(latest.get("error")),
                evidence_ids=state.evidence_ids,
            )
        if latest_step.action.name == "search_documents":
            evidence = latest.get("result", {}).get("evidence", [])
            if not evidence:
                return ToolCall(
                    "find_symbols",
                    {"pattern": "OnRemoteRequest", "path": TARGET_PATH, "max_results": 10},
                )
            section_id = evidence[0]["data"]["section_id"]
            return ToolCall("read_document_section", {"section_id": section_id, "max_chars": 12000})
        if latest_step.action.name == "read_document_section":
            return ToolCall(
                "find_symbols",
                {"pattern": "OnRemoteRequest", "path": TARGET_PATH, "max_results": 10},
            )
        if latest_step.action.name == "find_symbols":
            evidence = latest.get("result", {}).get("evidence", [])
            if not evidence:
                return SecurityConclusion(
                    verdict="inconclusive",
                    rationale="Joern did not locate the target OnRemoteRequest implementation.",
                    evidence_ids=state.evidence_ids,
                )
            symbol = evidence[0].get("data", {}).get("full_name") or evidence[0].get("summary")
            return ToolCall("get_control_flow", {"symbol": symbol, "max_results": 200, "max_depth": 8})
        flow_evidence = latest.get("result", {}).get("evidence", [])
        code = "\n".join(
            str(item.get("data", {}).get("code", ""))
            for item in flow_evidence
            if isinstance(item, dict)
        )
        protected = (
            "ReadInterfaceToken" in code
            and "GetDescriptor" in code
            and any(marker in code for marker in ("descripter != remoteDescripter", "<operator>.notEquals", "return FAIL"))
        )
        return SecurityConclusion(
            verdict="protected" if protected else "vulnerable",
            rationale=(
                "The document requires a receiver-side interface-token gate, and the code evidence shows that the gate dominates dispatch."
                if protected
                else "The document requires a receiver-side interface-token gate, but the code evidence does not show a rejecting gate before dispatch."
            ),
            evidence_ids=state.evidence_ids,
        )


def _git(
    repository: Path,
    *arguments: str,
    audit_journal: DurableAuditJournal | None = None,
) -> str:
    command_input = {
        "argv": ["git", *arguments],
        "cwd": str(repository),
        "timeout_seconds": 120,
    }
    operation = "git.{}".format(arguments[0] if arguments else "command")
    started_at = datetime.now(timezone.utc).isoformat()
    started = perf_counter()
    metadata = {"runtime": "host", "tool": "git"}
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
            ["git", *arguments],
            cwd=str(repository),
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
        raise RuntimeError("git command failed: {}".format(exc)) from exc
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
                        "message": completed.stderr.strip() or "git command failed",
                    }
                ),
                started_at=started_at,
                ended_at=datetime.now(timezone.utc).isoformat(),
                duration_ms=round((perf_counter() - started) * 1000, 3),
                metadata=metadata,
            ),
        )
    if completed.returncode:
        raise RuntimeError(completed.stderr.strip() or "git command failed")
    return completed.stdout.strip()


def _checkout_clean(
    repository: Path,
    commit: str,
    *,
    audit_journal: DurableAuditJournal | None = None,
) -> None:
    if _git(repository, "status", "--porcelain", audit_journal=audit_journal):
        raise RuntimeError("full-repository acceptance requires a clean dedicated checkout")
    _git(repository, "checkout", "--detach", commit, audit_journal=audit_journal)
    actual = _git(repository, "rev-parse", "HEAD", audit_journal=audit_journal)
    if actual != commit or _git(
        repository, "status", "--porcelain", audit_journal=audit_journal
    ):
        raise RuntimeError("failed to materialize an immutable clean commit")


def run_full_repository_acceptance(
    *,
    repository_root: str | Path,
    knowledge_root: str | Path,
    output_root: str | Path,
    provider: DockerJoernProvider | None = None,
    api_model: str | None = None,
    api_mode: str = "responses",
    report_name: str | None = None,
) -> dict[str, Any]:
    repository = Path(repository_root).resolve(strict=True)
    knowledge = Path(knowledge_root).resolve(strict=True)
    output = Path(output_root)
    output.mkdir(parents=True, exist_ok=True)
    external_journal_path = output / "event-journals" / "useriam-external-commands.jsonl"
    external_journal = DurableAuditJournal(
        external_journal_path,
        task_id="useriam-external-commands",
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
    document_paths = sorted(knowledge.rglob("*.md")) + sorted(knowledge.rglob("*.html"))
    document_index = HierarchicalDocumentIndex.from_paths(document_paths, source_root=knowledge)
    results: list[dict[str, Any]] = []
    expected = {BEFORE_COMMIT: "vulnerable", AFTER_COMMIT: "protected"}

    for commit in (BEFORE_COMMIT, AFTER_COMMIT):
        _progress({"event": "commit_started", "commit": commit})
        _checkout_clean(repository, commit, audit_journal=external_journal)
        _progress({"event": "index_requested", "commit": commit})
        manifest = provider.index(
            IndexRequest(repository_root=str(repository), expected_commit=commit)
        )
        run_id = "useriam-full-{}".format(commit[:12])
        event_journal_path = output / "event-journals" / "{}.jsonl".format(run_id)
        event_journal = DurableAuditJournal(event_journal_path, task_id=run_id)
        code_context = SecurityMcpContext(run_id, manifest.index_id, tool_budget=10)
        document_context = DocumentMcpContext(run_id, tool_budget=5)
        code_service = SecurityCodeMcpService(
            provider=provider,
            contexts={(run_id, manifest.index_id): code_context},
        )
        document_service = DocumentKnowledgeMcpService(
            index=document_index,
            contexts={run_id: document_context},
        )
        gateway = CompositeToolGateway(
            {
                "security-code": LocalServiceToolGateway(
                    code_service, code_context, name="dig-security-code-mcp"
                ),
                "documents": LocalServiceToolGateway(
                    document_service,
                    document_context,
                    name="dig-document-knowledge-mcp",
                ),
            }
        )
        tool_definitions = gateway.list_tools()
        if not api_model:
            backend = KnowledgeAwareUserIAMBackend()
        elif api_mode == "chat_completions":
            backend = OpenAICompatibleChatSecurityBackend(
                tool_definitions=tool_definitions, model=api_model
            )
        elif api_mode == "responses":
            backend = OpenAIResponsesSecurityBackend(
                tool_definitions=tool_definitions, model=api_model
            )
        else:
            raise ValueError("api_mode must be responses or chat_completions")
        run = SecurityAgentRunner(
            gateway=gateway,
            backend=backend,
            on_event=_progress,
            audit_journal=event_journal,
        ).run(
            SecurityAgentTask(
                task_id=run_id,
                instruction=(
                    "Audit the native IPC receiver in {}. Use architecture/security documentation when useful, "
                    "then verify the requirement against static code evidence. Determine whether recognized "
                    "request dispatch is protected by a receiver-side interface-token rejection gate."
                ).format(TARGET_PATH),
                max_steps=10,
            )
        )
        actual = run.conclusion.verdict
        trace_path = output / "traces" / "{}.jsonl".format(run_id)
        decision_trace = append_decision_trace_jsonl(run, trace_path)
        result = {
            "commit": commit,
            "index_id": manifest.index_id,
            "provider_version": manifest.provider_version,
            "backend": "{}:{}".format(api_mode, api_model) if api_model else "deterministic-knowledge-aware",
            "agent_result": run.to_dict(),
            "decision_trace": decision_trace,
            "trace_path": trace_path.relative_to(output).as_posix(),
            "event_journal_path": event_journal_path.relative_to(output).as_posix(),
            "event_journal_trace_id": event_journal.trace_id,
            "event_journal_verified": verify_event_journal(event_journal_path),
            "expected_verdict": expected[commit],
            "passed": actual == expected[commit],
        }
        results.append(result)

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
        "target_path": TARGET_PATH,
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
    report_name = report_name or ("full-repo-api-report.json" if api_model else "full-repo-report.json")
    (output / report_name).write_text(
        json.dumps(report, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
        encoding="utf-8",
    )
    return report
