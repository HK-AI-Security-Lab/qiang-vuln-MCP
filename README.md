# dig — 离线漏洞知识构建管线

`dig` 把两类原始知识（历史碎片 + 专家文档）离线加工成一套**可被漏洞挖掘系统按需调用**的知识库：

- `RAG 向量库` — 语义召回背景知识、设计原理、流程说明
- `结构化规则库` — 硬约束 / 软指导的规则匹配与校验（`must / should / may`）
- `漏洞判例库` — 相似案例、误报排除条件、去重签名

当前是 MVP：本地 `jsonl/yaml` 落盘 + 可选本地 Qdrant 向量库，重点是**主干跑通、契约稳定、可测试**。质量控制层、Multi-Agent 运行时、Harness 评测闭环放在后续阶段（见 `docs/roadmap.md`）。

## 架构一览

两条输入流水线，在写入层（D）汇合：

```
A1 历史碎片            B1 线索提取   B2 模式聚类   B3 模式库生成
fragments.jsonl  ->  ClueCard   ->  GenericPattern -> DangerPatternEntry
                                                          \  (描述/规则/判例视角)
                                                           \
A2 专家文档            C1 语义切片   C2 分类                          D1/D2/D3
md / pdf        ->  SemanticChunk -> constraint/principle/case/process
                                          |          |          |
                                       C3 规则    C4 案例卡   C5 向量
                                       StructuredRule  VulnCaseCard  VectorRecord
                                          \          |          /
                                           \        |         /
                                            D1 RAG  D2 规则  D3 判例
```

- `mode=a1`：只跑左侧（历史经验模式）
- `mode=a2`：只跑右侧（规则 + 判例 + 向量）
- `mode=both`（默认）：两条线都跑，在 D 层融合

## 仓库结构

```text
dig/
  src/
    pipeline/        # 总编排 + 数据契约
      run_offline_pipeline.py   # run_offline_pipeline(mode="a1|a2|both")
      contracts.py              # 全部数据结构（HistoricalFragment / ClueCard / ... )
    source/          # A1/A2 输入加载（jsonl / md / pdf）
    fragment/        # B1/B2/B3 历史碎片处理
    expert_doc/      # C1/C2/C3/C4/C5 专家文档处理
    store/           # D1/D2/D3 产物落盘
    infra/           # embedding 客户端（hash / fastembed / auto）
    agent/           # 知识库检索 + 工具调用 Agent（mock / vllm LLM）
      knowledge_store.py        # 读取 rules/cases/rag_vectors，提供 query_*
      agent.py                  # ToolCallingAgent（before/after 验证）
  scripts/
    run_pipeline_entry.py       # 双入口 CLI（--mode a1/a2/both）
    run_incremental_pipeline.py # 跑管线 + Qdrant 增量 upsert
    run_agent_demo.py           # Case1(无KB) vs Case2(有KB) 验证 demo
    qdrant_local_demo.py        # 本地/远程 Qdrant index/upsert/query/bench
    demo_rag_query.py           # 文件级 RAG 检索（不走 DB）
    generate_demo_pdf.py        # 生成 demo PDF
  data/
    input/           # 原始输入（fragments / expert_docs，含 openharmony 语料）
    output/          # 中间产物与最终产物（运行时生成，已 gitignore）
    qdrant_local/    # 本地 Qdrant 数据与 manifest（运行时生成，已 gitignore）
  tests/             # contracts / source / fragment / expert_doc / store / pipeline / agent
  docs/
    global_end_to_end_guide.md     # 端到端说明 + 产物字段解释
    pipeline_two_entry_rag_demo.md # 双入口 demo 实跑记录
    rag_db_local_and_scale.md      # Qdrant 本地落地与大规模扩展
    roadmap.md                     # 分阶段路线图
  workflow.md        # 离线主干 Mermaid + 架构评审补充
  dev.md             # MVP 开发架构组织与分阶段门禁
```

## 安装

需要 Python 3.9+（开发目标 3.11+）。

```bash
python -m pip install -r requirements.txt
# 或仅装核心 + 测试：
python -m pip install -e ".[dev]"
```

可选 extras：`[pdf]`（pypdf）、`[fastembed]`（真实语义向量）、`[qdrant]`（向量库）。

## 快速开始

> 说明：`scripts/run_pipeline_entry.py` 会自动把 `src/` 加入 `sys.path`，可直接运行。
> 用 `python -m pipeline.run_offline_pipeline` 时需要先把 `src/` 放到路径上：
> bash 用 `PYTHONPATH=src python -m ...`，Windows cmd 用 `set PYTHONPATH=src && python -m ...`。
> 安装为包（`pip install -e .`）后两种方式都无需手动设路径。

### 1. 双入口合并跑（默认）

```bash
PYTHONPATH=src python -m pipeline.run_offline_pipeline \
  --mode both \
  --fragments-path data/input/fragments \
  --docs-path data/input/expert_docs/demo_web \
  --output-root data/output/demo_web
```

### 2. 只跑某一条入口

```bash
# A1：历史碎片 -> 经验模式
python scripts/run_pipeline_entry.py --mode a1 \
  --fragments-path data/input/fragments \
  --output-root data/output/demo_entry_a1

# A2：专家文档（md/pdf）-> 规则/判例/向量
python scripts/run_pipeline_entry.py --mode a2 \
  --docs-path data/input/expert_docs/demo_web/owasp_sql_injection.pdf \
  --output-root data/output/demo_entry_a2
```

### 3. 跑管线 + 增量入库 Qdrant

```bash
python scripts/run_incremental_pipeline.py \
  --mode both \
  --fragments-path data/input/fragments \
  --docs-path data/input/expert_docs/demo_web \
  --output-root data/output/real_embed_demo \
  --embedding-provider fastembed \
  --embedding-model BAAI/bge-small-en-v1.5 \
  --db-path data/qdrant_local \
  --collection vuln_knowledge_real
```

`--embedding-provider` 取 `hash`（离线快速、零依赖）/ `fastembed`（真实语义）/ `auto`（优先真实模型，失败回退 hash）。**建库与查询必须用同一向量模型**，否则召回会漂。

## 产物说明

跑完后在 `--output-root` 下生成 `frag/ doc/ kb/` 三类产物：

| 文件 | 内容 | 来源 |
| --- | --- | --- |
| `frag/clue_cards.jsonl` | 漏洞线索卡 | B1 |
| `doc/semantic_chunks.jsonl` | 语义切片 | C1 |
| `doc/classified_chunks.jsonl` | 切片分类（constraint/principle/case/process） | C2 |
| `kb/rag_vectors.jsonl` | 向量记录 + 模式描述索引 | D1（C5 + B3） |
| `kb/rules.yaml` | 结构化规则 + 模式规则草案 | D2（C3 + B3） |
| `kb/case_cards.jsonl` | 漏洞判例卡 + 模式判例 | D3（C4 + B3） |

字段含义详见 `docs/global_end_to_end_guide.md`。

`run_offline_pipeline` 返回统计字典，例如：

```json
{
  "mode": "both",
  "stages_run": ["a1", "a2"],
  "fragments": 3, "docs": 4, "clue_cards": 3, "patterns": 2,
  "rules": 4, "cases": 4, "vectors": 12,
  "outputs": { "clue_cards": "...", "semantic_chunks": "...", "...": "..." }
}
```

`mode=a1` 时 `docs/vectors/rules` 为 0（但 `kb/*` 仍含 B3 派生的模式条目）；`mode=a2` 时 `fragments/clue_cards/patterns` 为 0。

## 测试

```bash
python -m pytest            # 全量门禁
python -m pytest tests/pipeline -q   # 端到端 + 双入口
```

测试覆盖：契约校验、输入解析（含空/脏输入）、B/C 各阶段结构化输出、入库格式、E2E 冒烟、双入口 `a1/a2/both` 模式与失败路径。

## 设计边界（当前版本不做）

以下能力在 `docs/roadmap.md` 的后续阶段：

- 质量控制层（冲突检测、置信度评分、版本治理、人工复核）
- 在线 Multi-Agent 运行时（Scanner / Triage / Verifier / Report）
- Harness 评测闭环与误报/漏报回流

## OpenHarmony 知识库与 Agent 验证 demo

针对 4 个 OpenHarmony 子系统准备了安全经验语料，跑通管线后得到可被 Agent 调用的知识库：

- **ArkUI ACE Engine** — NAPI 参数校验、JS/Native 生命周期、异步回调 use-after-free
- **Communication DSoftBus** — 未授权设备连接、认证绕过、数据包解析、重放
- **graphic_graphic_2d** — buffer 越界、Surface/Canvas 生命周期、IPC 权限
- **useriam_user_auth_framework** — challenge 重放、凭据存储边界、执行器调度

语料位置（已纳入仓库）：

- 专家文档：`data/input/expert_docs/openharmony/{ace_engine,dsoftbus,graphic_2d,useriam}.md`
- 历史碎片：`data/input/fragments/openharmony_fragments.jsonl`（12 条 commit/issue/postmortem）

生成知识库：

```bash
python scripts/run_pipeline_entry.py --mode both \
  --fragments-path data/input/fragments/openharmony_fragments.jsonl \
  --docs-path data/input/expert_docs/openharmony \
  --output-root data/output/openharmony
```

产物（`data/output/openharmony/kb/`）：`rules.yaml`（9 条，含 `must` 级约束与 OH 描述）、`case_cards.jsonl`（含 OH 案例原文 `source_text`）、`rag_vectors.jsonl`（8 条向量 + 1 条模式描述）。

### Before / After 验证

`scripts/run_agent_demo.py` 对比“无知识库”与“有知识库”的 Agent 行为，证明有了数据，Agent 会调用工具、检索三类知识库并给出带引用的结论：

```bash
python scripts/run_agent_demo.py
```

- **Case 1（无 KB）**：`tools_available=[]`，0 次工具调用，`grounded=false`，回答“无知识库可用”。
- **Case 2（有 KB）**：`tools_available=[query_rules, query_cases, query_rag]`，3 次工具调用，`grounded=true`，引用 `rule-* / case-* / vec-*` 并输出基于 OH 规则/案例/向量的结论。

默认用确定性 `mock` 后端（无需 LLM，结果可复现，测试断言即基于此）。若要接真实 LLM 工具调用（如 vllm）：

```bash
python scripts/run_agent_demo.py --backend llm \
  --llm-base-url http://<host>:8000/v1 \
  --llm-model <model-name>
```

`--backend llm` 走 OpenAI 兼容 `/chat/completions` 工具调用循环，自动查询三类知识库后再作答。检索模块：`src/agent/knowledge_store.py`；Agent：`src/agent/agent.py`。

> 说明：默认 `--embedding-provider hash` 的向量是确定性但非语义的，`query_rag` 召回相关性较弱；规则库 / 判例库按关键词召回是稳定且 OH 相关的。要更强的语义召回，用 `--embedding-provider fastembed` 重建知识库（建库与查询须用同一模型）。

## 许可

MIT
