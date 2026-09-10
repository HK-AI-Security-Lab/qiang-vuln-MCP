# DIG release bundle

这个目录同时保存当前发行 wheel。`dist/*.whl` 可以进入 GitHub。

当前版本：

| Wheel | SHA-256 |
|---|---|
| `dig_mcp_gateway-2.1.0-py3-none-any.whl` | `9f7a4019c97952682bdc32e9ce90f256ad0d393e7725b6a0d0bef4f623d95069` |
| `dig_security_code_mcp-2.1.0-py3-none-any.whl` | `a3e9d680f8559a16bd5a5b60a458f639b209846effd9b2e4e0157e72cb4546bb` |
| `dig_document_knowledge_mcp-1.3.1-py3-none-any.whl` | `7ab626ec5cbb4897ef8900732627b82a7f9f039684ccc54e1e200aabdef56120` |

安装：

```bash
python -m pip install --find-links . \
  "dig-mcp-gateway[mcp]==2.1.0" \
  "dig-security-code-mcp==2.1.0" \
  "dig-document-knowledge-mcp==1.3.1"
```

维护者必须先 bump SemVer 再运行 `python scripts/build_release_units.py`；构建拒绝覆盖同版本 wheel。
