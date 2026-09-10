# Script guide

Harness 使用者不需要运行本目录脚本；安装 `dist/` 中三个 wheel 后直接调用
`SecurityIntelligenceSession`。构建与发版步骤见仓库根 README。

维护者常用脚本：

- `build_release_units.py`：构建三个当前版本 wheel 到根目录 `dist/`。
- `sync_release_units.py`：从 `src/` 同步发行白名单到 `packages/`。
- `build_document_index.py`：单独准备文档索引。
- `smoke_stdio_tool_gateway.py`：无模型 MCP discovery/call 冒烟。
- `smoke_pdf_document_knowledge.py`：真实文档索引 BM25 冒烟。

`run_security_useriam*`, `smoke_operational_runbooks.py`, and replay scripts are internal acceptance tools.
脚本属于内部验收/可观测性工具。`demo_rag_query.py`、`qdrant_local_demo.py`、
`run_incremental_pipeline.py`、`run_pipeline_entry.py` 属于冻结旧管线。
