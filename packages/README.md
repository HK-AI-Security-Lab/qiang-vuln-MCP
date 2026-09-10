# Release package sources

这里是三个独立 Python distribution 的自包含发行源码，不是最终安装目录：

- `dig-mcp-gateway`：Harness 侧 SDK、MCP client、统一 Session 和审计基础
- `dig-security-code-mcp`：9 个 Joern 静态代码工具
- `dig-document-knowledge-mcp`：3 个文档工具及 PDF/Markdown/HTML/URL 入库

最终 wheel 位于仓库根目录 `dist/`。开发时先修改 `src/`，再运行：

```bash
python scripts/sync_release_units.py --write
python scripts/build_release_units.py
```

不要直接修改 `packages/*/src`；同步脚本会覆盖它。冻结的旧 Knowledge Card/RAG
和 OpenAnt 模块不在发行白名单中，不会进入 wheel。
