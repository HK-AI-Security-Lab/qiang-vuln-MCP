# Knowledge source configuration

复制 `knowledge-sources.example.yaml` 为 `knowledge-sources.yaml`，填写本地
PDF/Markdown/HTML 文件、目录和受控 HTTP(S) URL。相对路径以 YAML 文件所在目录为基准。

`knowledge-sources.yaml` 是本机配置，不会进 Git。Harness 将该路径传给
`SecurityIntelligenceConfig(document_config_path=...)`。

URL 仅在离线准备阶段抓取；在线 Agent 查询的是本地 Document Knowledge MCP 索引。
仓库自带示例文档：`examples/knowledge/sample-security-notes.md`。
