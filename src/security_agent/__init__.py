"""Model-driven security investigation over code and document MCP tools."""

from code_knowledge.security_contracts import SecurityConclusion
from execution_audit import (
    DurableAuditJournal,
    ExecutionEnvelope,
    read_event_journal,
    verify_event_journal,
)

from .audit import (
    append_decision_trace_jsonl,
    build_decision_trace,
    verify_decision_trace_jsonl,
)
from .causal_replay import (
    CausalReplayDecision,
    CausalReplayPlanner,
    CausalReplayPolicy,
    CausalReplayQueue,
    CausalReplayScheduler,
)
from .composite import CompositeMcpContext, CompositeSecurityMcpService
from .model_loop import (
    AgentProtocolError,
    AgentRunResult,
    SecurityAgentRunner,
    SecurityAgentTask,
    ToolCall,
)
from .openai_compatible_backend import OpenAICompatibleChatSecurityBackend
from .openai_backend import OpenAIResponsesSecurityBackend
from .receipt import DecisionReceipt, DecisionReceiptError
from .tool_gateway import (
    CompositeToolGateway,
    LocalServiceToolGateway,
    StdioMcpServer,
    StdioMcpToolGateway,
    ToolDefinition,
    ToolGateway,
    ToolGatewayError,
    coerce_tool_definitions,
)

__all__ = [
    "AgentProtocolError",
    "AgentRunResult",
    "append_decision_trace_jsonl",
    "build_decision_trace",
    "verify_decision_trace_jsonl",
    "CausalReplayDecision",
    "CausalReplayPlanner",
    "CausalReplayPolicy",
    "CausalReplayQueue",
    "CausalReplayScheduler",
    "CompositeMcpContext",
    "DecisionReceipt",
    "DecisionReceiptError",
    "DurableAuditJournal",
    "ExecutionEnvelope",
    "OpenAICompatibleChatSecurityBackend",
    "CompositeSecurityMcpService",
    "OpenAIResponsesSecurityBackend",
    "SecurityAgentRunner",
    "SecurityAgentTask",
    "SecurityConclusion",
    "CompositeToolGateway",
    "LocalServiceToolGateway",
    "StdioMcpServer",
    "StdioMcpToolGateway",
    "ToolDefinition",
    "ToolGateway",
    "ToolGatewayError",
    "ToolCall",
    "coerce_tool_definitions",
    "read_event_journal",
    "verify_event_journal",
]
