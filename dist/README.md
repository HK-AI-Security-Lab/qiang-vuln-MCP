# DIG release bundle

这个目录同时保存当前发行 wheel。`dist/*.whl` 可以进入 GitHub。

当前版本：

| Wheel | SHA-256 |
|---|---|
| `dig_mcp_gateway-1.6.0-py3-none-any.whl` | `e676f4deb5298df8e4df7ed64cce90d8fff27e373fc440429e99098e564ec5c9` |
| `dig_security_code_mcp-1.3.2-py3-none-any.whl` | `3c1e456ee2173801be5cbd816a798b87be4fe7f879e134963e833528cf4957de` |
| `dig_document_knowledge_mcp-1.3.0-py3-none-any.whl` | `4b34066bbd9d57f2a79ef4301ea8496bf82e0a525a739e093f02ffc1b7e5bf6e` |

安装：

```bash
python -m pip install --find-links . \
  "dig-mcp-gateway[mcp]==1.6.0" \
  "dig-security-code-mcp==1.3.2" \
  "dig-document-knowledge-mcp==1.3.0"
```

维护者必须先 bump SemVer 再运行 `python scripts/build_release_units.py`；构建拒绝覆盖同版本 wheel。
