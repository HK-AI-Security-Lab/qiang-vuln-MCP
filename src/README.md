# Source tree guide

`src/` 只保留当前产品的规范源码。改这里，然后用
`scripts/sync_release_units.py --write` 同步到 `packages/` 再打包。

- `dig_mcp_gateway`：Multi-Agent Harness 唯一需要直接导入的 SDK。
- `security_code_mcp` + `code_knowledge`：Security Code MCP 与 Joern provider（9 个工具）。
- `document_knowledge_mcp` + `knowledge`：Document Knowledge MCP、BM25 和离线入库。
- `execution_audit`：哈希链 journal、轻量实时分析和 Runbook。

进入 wheel 的精确文件白名单以 `scripts/sync_release_units.py` 的
`RELEASE_FILES` 为准。
