from __future__ import annotations

import argparse
from datetime import datetime, timezone
from pathlib import Path

from execution_audit import DurableAuditJournal, ExecutionEnvelope


def _envelope(
    component: str,
    operation: str,
    status: str,
    *,
    input_value=None,
    output_value=None,
    error=None,
    metadata=None,
) -> ExecutionEnvelope:
    now = datetime.now(timezone.utc).isoformat()
    return ExecutionEnvelope.create(
        component=component,
        operation=operation,
        status=status,
        input_value={} if input_value is None else input_value,
        output_value=output_value,
        error=error,
        started_at=now,
        ended_at=now if status != "started" else "",
        duration_ms=1.0 if status != "started" else None,
        metadata=metadata,
    )


def main() -> None:
    parser = argparse.ArgumentParser(
        description="Create a no-model demo journal for failure analysis"
    )
    parser.add_argument("--output", type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        parser.error("output already exists; choose a new path")

    journal = DurableAuditJournal(
        args.output, task_id="task10-11-demo", trace_id="task10-11-demo"
    )
    tool_input = {
        "name": "find_symbols",
        "arguments": {"pattern": "DefinitelyMissing"},
    }
    empty_output = {"ok": True, "result": {"evidence": []}}
    for _ in range(2):
        journal.append(
            "mcp.tool.completed",
            {"tool": "find_symbols", "ok": True},
            envelope=_envelope(
                "mcp_tool",
                "find_symbols",
                "ok",
                input_value=tool_input,
                output_value=empty_output,
                metadata={"service": "SecurityCodeMcpService"},
            ),
        )

    journal.append(
        "external.command.failed",
        {"operation": "poc.compile"},
        envelope=_envelope(
            "external_command",
            "poc.compile",
            "error",
            input_value={"argv": ["hdc", "shell", "build"]},
            error=RuntimeError(
                "HDC toolchain could not connect to virtual machine"
            ),
            metadata={"tool": "hdc"},
        ),
    )
    journal.append(
        "model.request.failed",
        {"operation": "decision"},
        envelope=_envelope(
            "model",
            "decision",
            "error",
            error=RuntimeError(
                "AgentProtocolError: invalid Decision Receipt schema"
            ),
            metadata={"backend": "openai-compatible"},
        ),
    )
    journal.append(
        "mcp.tool.failed",
        {"tool": "get_data_flow"},
        envelope=_envelope(
            "mcp_tool",
            "get_data_flow",
            "error",
            error=RuntimeError("provider returned an internal error"),
            metadata={"service": "SecurityCodeMcpService"},
        ),
    )
    journal.append(
        "mcp.tool.failed",
        {"tool": "find_symbols"},
        envelope=_envelope(
            "mcp_tool",
            "find_symbols",
            "error",
            output_value={
                "error": {"code": "invalid_input", "message": "pattern is required"}
            },
            metadata={"service": "SecurityCodeMcpService"},
        ),
    )
    journal.append(
        "agent.run.started",
        {"demo": True},
        envelope=_envelope(
            "agent",
            "security_agent.run",
            "started",
            metadata={"runner": "SecurityAgentRunner"},
        ),
    )
    journal.append(
        "agent.run.failed",
        {"demo": True},
        envelope=_envelope(
            "agent",
            "security_agent.run",
            "error",
            error=RuntimeError("unexpected terminal failure"),
            metadata={"runner": "SecurityAgentRunner"},
        ),
    )
    print(args.output)


if __name__ == "__main__":
    main()
