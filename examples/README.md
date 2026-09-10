# Harness examples

首选示例是 `harness_with_security_intelligence_session.py`。它展示外部 Harness 如何：

1. 提供目标 Git 仓库、workspace 和知识源 YAML
2. 自动准备/复用 Joern 与文档索引
3. 启动两个持久 stdio MCP session
4. 获取 12 个动态工具定义并交给自己的模型策略
5. 在退出时关闭子进程并写入审计产物

`knowledge/` 下放本机 PDF/Markdown 即可；Git 只跟踪公开示例
`sample-security-notes.md`。

`simple_vulnerability_harness.py` 是内部确定性验收示例，用于证明 MCP transport、证据
和审计链工作正常，不代表通用漏洞检出率。
