# DIG Security Intelligence MCP

DIG 给已有的漏洞挖掘 Multi-Agent Harness 增加两套可审计工具：

- **Security Code MCP**：基于 Docker Joern 的受控静态代码查询
- **Document Knowledge MCP**：PDF / Markdown / HTML / URL 的分层文档检索

DIG **不规定**模型、Planner、Agent 数量或调度框架。Harness 只需动态获取工具 Schema，并把模型选择的调用转发给 Gateway。

当前发行版本：

| 包 | 版本 | 角色 |
|---|---:|---|
| `dig-mcp-gateway` | **2.1.0** | Harness 侧 SDK：准备索引、启动两个 MCP、组合工具、管理 run 与审计 |
| `dig-security-code-mcp` | **2.1.0** | 9 个受控 Joern 代码工具 |
| `dig-document-knowledge-mcp` | **1.3.1** | 3 个分层文档工具；Okapi BM25 |

三个包都要求 **Python 3.10+**。

## 快速开始

### 前置条件

- Python 3.10+（当前验证环境是 3.11）
- Docker CLI 可用。Security Code MCP 用 digest 固定的 Joern 镜像建 CPG，不需要额外虚拟机
- 目标代码必须是 **干净的 Git 仓库**；生产调查请固定完整 commit
- Joern 当前只索引 **C/C++** 源文件（`.c/.cc/.cpp/.cxx/.h/.hpp` 等）
- 至少提供一份本地 PDF/Markdown/HTML、目录，或受控 HTTP(S) URL

### 从已构建 wheel 安装

wheel 构建后出现在 `dist/`。当前版本的 `dist/*.whl` 是已经发布的成品。

```bash
python -m pip install --find-links dist \
  "dig-mcp-gateway[mcp]==2.1.0" \
  "dig-security-code-mcp==2.1.0" \
  "dig-document-knowledge-mcp==1.3.1"
```

验证：

```bash
python -c "import dig_mcp_gateway, security_code_mcp, document_knowledge_mcp as d; print(dig_mcp_gateway.__version__, security_code_mcp.__version__, d.__version__)"
```

应输出：

```text
2.1.0 2.1.0 1.3.1
```

### 从源码做开发安装

只改 MCP / Gateway 时，在仓库根目录：

```bash
python -m pip install -e "./packages/dig-mcp-gateway[mcp]"
python -m pip install -e ./packages/dig-security-code-mcp
python -m pip install -e ./packages/dig-document-knowledge-mcp
```

不要 `pip install .`。根包会把 `src/` 下冻结的旧管线一并装进去。

### 准备知识源

复制示例配置：

```bash
cp configs/knowledge-sources.example.yaml configs/knowledge-sources.yaml
```

`configs/knowledge-sources.yaml` 已被 gitignore，用来放本机路径。相对路径以 YAML 所在目录为基准。仓库自带一份示例文档：`examples/knowledge/sample-security-notes.md`。

### 接到自己的 Harness

```python
from pathlib import Path
from dig_mcp_gateway import SecurityIntelligenceConfig, SecurityIntelligenceSession

def run_security_agent(agent, *, repository: Path, run_id: str):
    config = SecurityIntelligenceConfig(
        repository_root=repository,
        expected_commit="<FULL_GIT_COMMIT>",
        workspace_root=Path("./dig-runs"),
        document_config_path=Path("configs/knowledge-sources.yaml"),
        run_id=run_id,
        code_tool_budget=20,
        document_tool_budget=12,
    )

    with SecurityIntelligenceSession(config) as tools:
        definitions = tools.list_tools()
        return agent.run(
            tool_definitions=definitions,
            call_tool=tools.call_tool,
        )
```

核心契约只有：

```python
definitions = tools.list_tools()       # name / description / input_schema
result = tools.call_tool(name, args)   # 规范化 MCP 结果
tools.close()                          # with 语句会自动调用
```

无模型冒烟（不产生 LLM 费用）：

```bash
python examples/harness_with_security_intelligence_session.py \
  --repository-root /path/to/target-repo \
  --expected-commit <FULL_GIT_COMMIT> \
  --workspace-root ./dig-runs \
  --document-config configs/knowledge-sources.yaml \
  --run-id harness-smoke-001
```

完整示例见 [`examples/harness_with_security_intelligence_session.py`](examples/harness_with_security_intelligence_session.py)。

### Multi-Agent 规则

- 一个调查 run 独占一个 `SecurityIntelligenceSession`、`run_id` 和工具预算
- 多个 Agent 可以共享同一个 `workspace_root`，复用不可变 Joern / 文档索引
- 第一次为新 commit 建索引时由 Harness 串行预热，之后再并行
- 不要让多个线程并发共享同一个 Session / stdio 连接
- 模型策略、任务分解、Agent 通信和最终结论仍由外部 Harness 负责

DIG Gateway 和两个 MCP **不会调用 LLM，也不会加载仓库 `.env`**。模型密钥留在 Harness。Session 默认用最小环境白名单启动子进程，排除 `OPENAI_API_KEY` 等。

## Agent 可获得的工具

一共 **12** 个工具。Harness 应始终用 `list_tools()` 的动态 Schema，不要在自己的代码里复制参数表。

Document Knowledge MCP：

| 工具 | 作用 |
|---|---|
| `search_documents` | Okapi BM25 检索章节 preview，返回可审计排名分项 |
| `read_document_section` | 按 `section_id` 分页读取父章节 |
| `get_document_outline` | 读取文档章节树 |

Security Code MCP：

| 工具 | 作用 |
|---|---|
| `find_symbols` | 按模式查找符号 |
| `read_symbol` | 读取单个符号完整函数体 |
| `read_source_file` | 按路径分页读源文件 |
| `get_call_graph` | 有界 N 跳调用图 |
| `get_control_flow` | 函数控制流 |
| `get_data_flow` | 受控 source-to-sink 数据流 |
| `discover_sinks` | 从入口方法枚举可达危险 sink |
| `get_evidence` | 按 evidence ID 回读 |
| `get_index_manifest` | commit、语言、文件和 provider 信息 |

工具结果形状：

```json
{
  "ok": true,
  "tool": "search_documents",
  "result": { "evidence": [] },
  "error": null
}
```

参数错误或预算耗尽返回 `ok=false`。MCP 启动、超时或协议问题抛 `ToolGatewayError`。

## 运行输出

由 Harness 的 `workspace_root` 决定：

```text
dig-runs/
├── code-indexes/                 可复用 Joern CPG
├── document-indexes/            可复用文档索引
├── operational-runbooks/        candidate/verified/active/retired
└── runs/<run-id>/
    ├── session.json
    ├── joern.jsonl
    ├── security-code-mcp.jsonl
    ├── document-knowledge-mcp.jsonl
    └── operational-memory.jsonl
```

哈希链 JSONL 是审计真源。

## 如何安全发布 wheel

正式产物只来自 `packages/` 的三个独立发行源，由 `src/` 白名单同步而来。不要对仓库根目录执行 `python -m build` / `python setup.py sdist`。

### 1. 改版本，不要覆盖已发布文件

- 分别改：
- `packages/dig-mcp-gateway/pyproject.toml` 与 `src/dig_mcp_gateway/version.py`
- `packages/dig-security-code-mcp/pyproject.toml` 与 `src/security_code_mcp/__init__.py`
- `packages/dig-document-knowledge-mcp/pyproject.toml` 与 `src/document_knowledge_mcp/__init__.py`

`scripts/build_release_units.py` **拒绝覆盖同版本 wheel**。已经发布过的版本必须 bump SemVer。

协议规则：

- PATCH：实现修复，不改公开 API / 线协议
- MINOR：向后兼容的新工具或可选字段
- MAJOR：删改工具名、必填参数、证据语义

两个 MCP 依赖 `dig-mcp-gateway>=1.0.0,<2.0.0`。已冻结的 `src/dig_mcp_gateway/contracts/v1.0.json` 发布后不可改写。

### 2. 同步发行源并构建

```bash
python scripts/freeze_mcp_protocol.py          # 只检查，不要随意 --write
python scripts/sync_release_units.py --write  # src/ -> packages/*/src
python scripts/sync_release_units.py         # 确认无漂移
python scripts/build_release_units.py        # 写出 dist/*.whl
```

构建会失败，如果：

- 已发布协议清单被改写或当前 schema 漂移
- `packages/` 与 `src/` 白名单不一致
- `dist/` 里已有同版本 wheel
- 冻结旧模块（OpenAnt、Knowledge Card/RAG 等）漏进 wheel

### 3. 发布前自检

在干净虚拟环境里安装刚打出的三个 wheel，确认版本号，再跑无模型 smoke。记录 SHA-256：

```bash
python -c "import hashlib, pathlib; p=pathlib.Path('dist');
[print(hashlib.sha256(f.read_bytes()).hexdigest(), f.name) for f in sorted(p.glob('*.whl'))]"
```

当前工作区已构建的当前版本：

| Wheel | SHA-256 |
|---|---|
| `dig_mcp_gateway-2.1.0-py3-none-any.whl` | `9f7a4019c97952682bdc32e9ce90f256ad0d393e7725b6a0d0bef4f623d95069` |
| `dig_security_code_mcp-2.1.0-py3-none-any.whl` | `a3e9d680f8559a16bd5a5b60a458f639b209846effd9b2e4e0157e72cb4546bb` |
| `dig_document_knowledge_mcp-1.3.1-py3-none-any.whl` | `7ab626ec5cbb4897ef8900732627b82a7f9f039684ccc54e1e200aabdef56120` |

把 wheel 挂到 GitHub（`dist/*.whl` 已允许跟踪）。不要把 `.env`、本机路径、内部笔记打进包。三个包目前也 **没有上传公共 PyPI**；若以后用 twine，先在隔离环境 `twine check dist/<new>.whl`，再确认账号和项目名。

## 如何理解仓库、如何改 MCP

### 目录

| 路径 | 是否公开产品 | 含义 |
|---|---|---|
| `packages/` | 是 | 三个自包含发行源。改完 `src/` 后必须同步过来再打包 |
| `src/dig_mcp_gateway` | 是 | Gateway SDK、Session、协议、审计入口 |
| `src/execution_audit` | 是 | 哈希链 journal 与 Operational Runbook |
| `src/security_code_mcp` | 是 | Code MCP 服务与 stdio |
| `src/code_knowledge` | 部分 | 只有白名单文件进入 wheel（Joern、证据契约、source access） |
| `src/document_knowledge_mcp` | 是 | Document MCP 服务与 stdio |
| `src/knowledge` | 部分 | 只有白名单文件进入 wheel（BM25、crawler、PDF/YAML 入库） |
| `configs/` | 是 | 知识源 YAML 示例 |
| `examples/` | 是 | Harness 适配示例 |
| `scripts/` | 维护者 | 同步、构建、协议冻结、smoke |
| `tests/` | 维护者 | 单元 / 协议 / 发行验收 |
| `docs/`、`总结/`、`trash/`、`.env` | 不进 Git | 本地笔记与归档 |

精确白名单以 [`scripts/sync_release_units.py`](scripts/sync_release_units.py) 的 `RELEASE_FILES` 为准。

### 改某个 MCP 时读什么

只改 **文档工具**（检索、章节、PDF/URL 入库）：

1. `src/document_knowledge_mcp/service.py` — 工具定义与调用
2. `src/document_knowledge_mcp/stdio.py` — stdio 参数绑定
3. `src/knowledge/documents.py`、`bm25.py`、`document_sources.py`、`configured_ingestion.py`
4. `tests/document_knowledge_mcp/`

只改 **代码工具**（Joern 查询、证据、读源码）：

1. `src/security_code_mcp/service.py` — 工具定义
2. `src/code_knowledge/joern.py` — 索引与查询校验
3. `src/code_knowledge/joern_scripts/*.sc` — 真正在容器里跑的受控查询
4. `tests/security_code_mcp/`、`tests/code_knowledge/`

只改 **Harness 接入面**（Session、预算、子进程、审计）：

1. `src/dig_mcp_gateway/session.py`
2. `src/dig_mcp_gateway/gateway.py`、`protocol.py`
3. `src/execution_audit/`
4. `tests/release_units/`

### 推荐修改顺序

1. 在 `src/` 改规范源码，不要手改 `packages/*/src`（同步脚本会覆盖）
2. 补测试：`python -m pytest tests/security_code_mcp tests/document_knowledge_mcp tests/release_units -q`
3. 若改了工具 Schema 或结果字段，先看 `src/dig_mcp_gateway/contracts/`。兼容新增才 bump minor 并更新清单；不要改写已发布的 `v1.0.json`
4. `python scripts/sync_release_units.py --write`
5. bump 版本后 `python scripts/build_release_units.py`

### 架构

```text
your multi-agent harness
        |
        | list_tools / call_tool
        v
SecurityIntelligenceSession (dig-mcp-gateway)
        |
        +-- Security Code MCP ------ Docker Joern CPG
        |
        +-- Document Knowledge MCP - local hierarchical BM25 index
```

## 能力边界

- Joern 只覆盖 C/C++；`code_languages` 只能是 `c`、`cpp` 或两者
- 目标仓库必须 `git status` 干净，且 `expected_commit` 必须是 **完整 SHA**，与 `HEAD` 完全一致
- 代码查询始终走共享 Joern worker：每个 run 一个持久容器，run 内所有查询和 Agent 复用它；`docker_context` 默认 `auto`，读取当前 `docker context show`，探测失败则用 `default`
- worker 容器有兜底回收：Harness 进程死亡（含 CI 取消、强杀）时 worker 通过 stdin EOF 感知并立即停止容器；即使 worker 也被杀，容器内看门狗在心跳停止 `joern_worker_idle_timeout_seconds`（默认 600 秒）后自动退出，由 `--rm` 删除，不会一直占内存
- 扫描图片型 PDF 不做 OCR
- 远程 HTTP MCP、多租户鉴权尚未产品化
- 稳定面就是上面 12 个 MCP 工具；Gateway 不再把 Semgrep/CodeQL/SARIF 当作公开产品 API

## License

MIT。见 [LICENSE](LICENSE)。
