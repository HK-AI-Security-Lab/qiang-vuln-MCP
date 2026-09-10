# Source tree guide

## 对外产品源码

- `dig_mcp_gateway`：Multi-Agent Harness 唯一需要直接导入的 SDK。
- `security_code_mcp` + `code_knowledge`：Security Code MCP 与 Joern provider（9 个工具）。
- `document_knowledge_mcp` + `knowledge`：Document Knowledge MCP、BM25 和离线入库。
- `execution_audit`：哈希链 journal、轻量实时分析和 Runbook。

## 内部参考实现

- `security_agent`：模型工具循环与 Decision Receipt 的参考 Harness，不是接入前置依赖。
- `causal_replay_worker`：离线 replay worker；fake backend 不代表真实因果验证。
- `experiment/security_useriam`：UserIAM 验收代码。

## 冻结历史代码

`agent`、`broker`、`eval`、`expert_doc`、`fragment`、`harness`、`knowledge_mcp`、
`pipeline`、`source`、`store` 及旧 experiment 属于冻结的 Knowledge Card/RAG
或早期实验路径。它们不进入 `dist/` 中的三个 wheel，也不是 Harness 接入面。

源码依赖与精确白名单以 `scripts/sync_release_units.py` 为准。
