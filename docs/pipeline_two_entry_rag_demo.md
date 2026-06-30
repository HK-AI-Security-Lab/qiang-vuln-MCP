# Multi-Agent 漏洞知识管线：双入口 + RAG 构建 + Demo 验证

## 1. 结论先说

当前实现已经支持并验证了两种入口：

- `A1 历史碎片入口`：`commit diff / issue / postmortem` -> 线索卡 -> 模式 -> 经验条目。
- `A2 专家文档入口`：`Markdown / PDF` -> 切片分类 -> 规则/案例/向量。

并且已用公开安全资料做了 demo，实际产出了：

- `RAG 向量库`
- `结构化规则库`
- `漏洞判例卡（经验卡）`

## 2. 在线资料来源（用于验证）

本次 demo 语料来源：

- [OWASP SQL Injection](https://owasp.org/www-community/attacks/SQL_Injection)
- [OWASP Input Validation Cheat Sheet](https://cheatsheetseries.owasp.org/cheatsheets/Input_Validation_Cheat_Sheet.html)
- [CWE-89](https://cwe.mitre.org/data/definitions/89)

这些资料已整理为本地 demo 文档：

- `data/input/expert_docs/demo_web/owasp_sql_injection.md`
- `data/input/expert_docs/demo_web/owasp_input_validation.md`
- `data/input/expert_docs/demo_web/cwe_89.md`

另外还生成了 PDF 文档用于验证 PDF 抽取链路：

- `data/input/expert_docs/demo_web/owasp_sql_injection.pdf`

## 3. 两种入口如何运行

## 3.1 A1 入口（只喂历史碎片）

```bash
PYTHONPATH=src python scripts/run_pipeline_entry.py \
  --mode a1 \
  --fragments-path data/input/fragments \
  --output-root data/output/demo_entry_a1
```

实际结果（已跑）：

- `fragments=3, docs=0, clue_cards=3, patterns=2`
- 说明：A1 入口可独立构建“历史经验模式侧”资产。

## 3.2 A2 入口（只喂专家文档，含 PDF）

```bash
PYTHONPATH=src python scripts/run_pipeline_entry.py \
  --mode a2 \
  --docs-path data/input/expert_docs/demo_web/owasp_sql_injection.pdf \
  --output-root data/output/demo_entry_a2
```

实际结果（已跑）：

- `fragments=0, docs=1, rules=1, cases=1, vectors=3`
- 说明：A2 入口可独立构建“规则+判例+RAG 向量”资产。

## 3.3 双入口合并跑（推荐默认）

```bash
PYTHONPATH=src python -m pipeline.run_offline_pipeline \
  --fragments-path data/input/fragments \
  --docs-path data/input/expert_docs/demo_web \
  --output-root data/output/demo_web
```

实际结果（已跑）：

- `fragments=3, docs=4, clue_cards=3, patterns=2, rules=4, cases=4, vectors=12`

## 4. RAG 是怎么构建的（当前实现）

`A2` 文档流：

1. 文档加载（`md/pdf`） -> `ExpertDocument`
2. 语义切片（`C1`） -> `SemanticChunk`
3. 分类（`C2`） -> `constraint / principle / case / process`
4. 向量化（`C5`） -> `VectorRecord`
5. 写入 `D1`：`kb/rag_vectors.jsonl`

`A1` 碎片流：

1. 历史碎片加载 -> `HistoricalFragment`
2. 线索抽取（`B1`） -> `ClueCard`
3. 模式聚类（`B2`） -> `GenericPattern`
4. 模式库生成（`B3`） -> `DangerPatternEntry`
5. 模式描述额外补充入 `D1`（可检索背景）

## 5. 经验卡、经验库里有什么

## 5.1 经验卡（判例库 `case_cards.jsonl`）

示例（来自 `data/output/demo_pdf/kb/case_cards.jsonl`）：

```json
{
  "case_id": "case-001",
  "trigger_condition": "unsafe data reaches sink",
  "root_cause": "missing input validation",
  "fix": "add validation and sanitize input before sink",
  "exclude_conditions": ["sanitizer exists and verified"]
}
```

这就是你要的“专家经验卡”最小形态：触发条件、根因、修复、误报排除条件。

## 5.2 规则库（`rules.yaml`）

示例（来自 `data/output/demo_pdf/kb/rules.yaml`）：

```yaml
- rule_id: rule-001
  title: Constraint
  scope:
    language: [generic]
  condition: external_input_before_sink
  requirement: must
  violation_risk: high
```

## 5.3 RAG 向量库（`rag_vectors.jsonl`）

示例（来自 `data/output/demo_web/kb/rag_vectors.jsonl`）：

```json
{
  "vector_id": "vec-007",
  "chunk_id": "chk-0015",
  "embedding": [0.07451, 0.952941, 0.933333, 0.607843, 0.352941, 0.94902, 0.619608, 0.180392],
  "metadata": {
    "knowledge_type": "principle",
    "doc_id": "doc-0003",
    "section": "Principle"
  }
}
```

## 6. RAG 检索 demo（已跑）

```bash
python scripts/demo_rag_query.py \
  --query "how to prevent sql injection with parameterized query" \
  --top-k 5
```

返回 Top 命中中可见 OWASP/CWE 的 principle chunk，被用于后续 agent 解释与证据引用。

## 7. 我做过的一次迭代（效果优化）

初版分类器只看 chunk 文本，导致部分 `Process` 段落被误分到 `Principle`。  
已迭代为“优先使用 section 标签，再回退文本关键词”：

- `section=Process` -> 优先归类 `process`
- `section=Case` -> 优先归类 `case`

迭代后，`classified_chunks.jsonl` 中流程段落分类已稳定。

## 8. 如何无缝切到大规模数据处理

当前代码是本地 `jsonl/yaml` MVP，但已经具备可迁移边界。建议按下面顺序扩展：

1. **入口扩展层**
   - 新增 connector：Git、Jira、Confluence、Wiki Dump、对象存储。
   - 保持输出仍是统一 `contracts.py` 数据结构，保证上游可替换。

2. **计算层**
   - 把 `run_offline_pipeline` 拆成可并行 stage（A1/B、A2/C、D 写入）。
   - 用任务队列/批处理框架调度（例如 Airflow / Ray / Spark）。

3. **存储层替换**
   - `D1`: `jsonl` -> 向量数据库（Milvus/pgvector/ES）
   - `D2`: `yaml` -> 规则表（OLTP/配置中心）
   - `D3`: `jsonl` -> 文档库/检索索引（ES/OpenSearch）

4. **质量与版本**
   - 给规则/判例/向量加版本字段与回滚机制。
   - 每批次保留快照（可复现实验和回溯）。

5. **评测层**
   - 固定评测集（漏洞样本+误报样本）做离线回归。
   - 指标：规则准确率、判例命中率、误报率、召回率。

## 9. 当前状态

- 代码已支持 `md + pdf` 专家文档抽取。
- 双入口（A1/A2）已可独立运行并可合并运行。
- 全量测试通过：`39 passed`。
