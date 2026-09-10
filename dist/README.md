# DIG release bundle

这个目录同时保存当前发行 wheel。`dist/*.whl` 可以进入 GitHub。

当前版本：

| Wheel | SHA-256 |
|---|---|
| `dig_mcp_gateway-2.0.0-py3-none-any.whl` | `ff8cf6c41feb783a984b5c3c8efc60a56efa9ffaf1fd63293378d1f081a8c0bc` |
| `dig_security_code_mcp-2.0.0-py3-none-any.whl` | `c85f050b4133149354917201ad46136552be65bc68087fc1179c439f59709eda` |
| `dig_document_knowledge_mcp-1.3.1-py3-none-any.whl` | `7ab626ec5cbb4897ef8900732627b82a7f9f039684ccc54e1e200aabdef56120` |

安装：

```bash
python -m pip install --find-links . \
  "dig-mcp-gateway[mcp]==2.0.0" \
  "dig-security-code-mcp==2.0.0" \
  "dig-document-knowledge-mcp==1.3.1"
```

维护者必须先 bump SemVer 再运行 `python scripts/build_release_units.py`；构建拒绝覆盖同版本 wheel。
