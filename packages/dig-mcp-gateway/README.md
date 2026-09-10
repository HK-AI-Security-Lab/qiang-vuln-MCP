# dig-mcp-gateway

Harness-side SDK for DIG's two MCP servers: Security Code MCP (Joern) and
Document Knowledge MCP. It freezes tool-result, error, evidence, and
durable-audit 1.x contracts.

```python
from dig_mcp_gateway import StdioMcpServer, StdioMcpToolGateway
```

Install `dig-mcp-gateway[mcp]` to enable stdio MCP sessions. Compatibility rules
are in the repository root README.

Gateway `1.6.0` provides `SecurityIntelligenceSession`, which prepares or reuses
the Joern CPG and hierarchical-document indexes, starts both persistent MCP
sessions, assigns run IDs and budgets, and closes them as one context manager:

```python
from dig_mcp_gateway import SecurityIntelligenceConfig, SecurityIntelligenceSession

with SecurityIntelligenceSession(SecurityIntelligenceConfig(
    repository_root="target-repo",
    workspace_root="dig-workspace",
    document_config_path="configs/knowledge-sources.yaml",
)) as tools:
    model_strategy(tools)
```

This path requires compatible `dig-security-code-mcp` and
`dig-document-knowledge-mcp` installations.

The stable tool surface is 9 Joern tools plus 3 document tools. Session does
not start Semgrep, CodeQL, or other extra analyzers. `docker_context` defaults
to `auto` and uses `docker context show` (falls back to `default`).
`code_languages` accepts only `c` and `cpp`.

YAML document sources, Operational Runbooks, recovery-aware ToolGateway, and
the `dig-runbooks` CLI remain part of this package. `dig-analysis-plan` prints
a read-only Joern/document execution plan.
