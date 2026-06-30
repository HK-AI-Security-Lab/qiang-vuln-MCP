# 离线知识构建开发架构组织（MVP）

## 1. 范围（只做这部分）

只覆盖 `workflow.md:2-112` 的离线主干：

- `SRC`：历史碎片、专家文档输入。
- `FRAG`：`B1/B2/B3`（线索提取 -> 模式聚类 -> 模式库生成）。
- `DOC`：`C1/C2/C3/C4/C5`（切片 -> 分类 -> 规则/案例/向量化）。
- `KB`：`D1/D2/D3` 入库。

当前不做：

- 质量控制层（冲突检测、人工复核、版本治理）。
- 在线多 Agent 调度。
- Harness 评测闭环。

## 2. 技术选型（先简单可跑）

- 语言：Python 3.11+。
- 数据格式：`jsonl` + `yaml`（便于追加和人工检查）。
- 存储：本地文件目录（后续再替换成 DB/向量库服务）。
- LLM/Embedding：通过统一 client 封装，避免业务代码绑定具体模型。

## 3. 代码目录组织

```text
project_root/
  src/
    pipeline/
      run_offline_pipeline.py      # 总编排
      contracts.py                 # 全部数据结构定义
      config.py                    # 路径/模型/参数
    source/
      load_fragments.py            # A1 输入归一化
      load_expert_docs.py          # A2 输入归一化
    fragment/
      clue_extractor.py            # B1
      pattern_clusterer.py         # B2
      pattern_library_builder.py   # B3
    expert_doc/
      semantic_slicer.py           # C1
      block_classifier.py          # C2
      rule_extractor.py            # C3
      case_card_builder.py         # C4
      vector_embedder.py           # C5
    store/
      rag_writer.py                # D1
      rule_writer.py               # D2
      case_writer.py               # D3
    infra/
      llm_client.py
      embedding_client.py
      text_utils.py
  data/
    input/
      fragments/
      expert_docs/
    output/
      frag/
      doc/
      kb/
```

## 4. 数据契约（每个部分怎么写 + 预期输出）

### 4.1 A1 历史碎片输入 -> `HistoricalFragment`

实现方式：

- 从 `commit diff / issue / 根因文档` 读取原始文本。
- 统一转成一个结构，保留来源和时间。

输出文件：

- `data/output/frag/historical_fragments.jsonl`

核心字段：

```json
{
  "fragment_id": "frag-0001",
  "source_type": "commit_diff|issue|postmortem",
  "source_ref": "repo#commit_or_issue",
  "text": "raw content",
  "created_at": "2026-06-29T00:00:00Z"
}
```

### 4.2 A2 专家文档输入 -> `ExpertDocument`

实现方式：

- 扫描 `data/input/expert_docs` 下文档。
- 提取标题、正文、代码块、段落边界。

输出文件：

- `data/output/doc/expert_documents.jsonl`

核心字段：

```json
{
  "doc_id": "doc-001",
  "title": "secure coding guide",
  "path": "data/input/expert_docs/secure.md",
  "content": "normalized markdown text"
}
```

### 4.3 B1 线索提取器 -> `ClueCard`

实现方式：

- 对每个 `HistoricalFragment` 调用 LLM 抽取漏洞线索。
- 强制返回结构化 JSON（失败则重试一次并记录错误）。

输出文件：

- `data/output/frag/clue_cards.jsonl`

核心字段：

```json
{
  "clue_id": "clue-1001",
  "fragment_id": "frag-0001",
  "weak_signal": "unvalidated input reaches sink",
  "root_cause": "missing validation",
  "trigger": "external request parameter",
  "fix_hint": "add allowlist validation",
  "tech_tags": ["input-validation", "injection"]
}
```

### 4.4 B2 模式聚类泛化 -> `GenericPattern`

实现方式：

- 对 `ClueCard` 的 `root_cause + trigger + tech_tags` 做 embedding。
- 用简单聚类（先用层次聚类/阈值聚合）生成 pattern group。
- 每组产出通用描述和代表线索。

输出文件：

- `data/output/frag/generic_patterns.jsonl`

核心字段：

```json
{
  "pattern_id": "pat-01",
  "theme": "输入未校验导致注入",
  "abstract_cause": "tainted data reaches sensitive sink",
  "representative_clues": ["clue-1001", "clue-1008"],
  "tags": ["injection", "taint-flow"]
}
```

### 4.5 B3 模式库生成 -> `DangerPatternEntry`

实现方式：

- 把 `GenericPattern` 扩展成可复用审计条目（描述、检测提示、排除条件、修复建议）。
- 该条目同时喂给 `D1/D2/D3`（描述/规则/判例视角）。

输出文件：

- `data/output/frag/danger_patterns.jsonl`

核心字段：

```json
{
  "entry_id": "dp-01",
  "pattern_id": "pat-01",
  "description": "用户输入直接拼接 SQL",
  "detection_hints": ["string concat to query API", "no parameterized query"],
  "exclude_hints": ["prepared statement is used"],
  "fix_suggestions": ["use parameterized query", "sanitize input"]
}
```

### 4.6 C1 语义切片 -> `SemanticChunk`

实现方式：

- 按标题、代码块、列表边界切片，保证一个 chunk 语义完整。
- 每个 chunk 保留来源文档和位置。

输出文件：

- `data/output/doc/semantic_chunks.jsonl`

核心字段：

```json
{
  "chunk_id": "chk-001",
  "doc_id": "doc-001",
  "section": "输入校验规范",
  "chunk_text": "..."
}
```

### 4.7 C2 知识块分类 -> `ClassifiedChunk`

实现方式：

- 分类标签固定四类：`constraint | principle | case | process`。
- 先规则匹配（关键词）再 LLM 兜底。

输出文件：

- `data/output/doc/classified_chunks.jsonl`

核心字段：

```json
{
  "chunk_id": "chk-001",
  "knowledge_type": "constraint",
  "reason": "contains mandatory language"
}
```

### 4.8 C3 规则抽取 -> `StructuredRule`

实现方式：

- 仅处理 `constraint` 类型 chunk。
- 抽取条件、范围、违反后果，生成 YAML 规则。

输出文件：

- `data/output/kb/rules.yaml`

核心字段：

```yaml
- rule_id: rule-001
  title: 输入必须做白名单校验
  scope:
    language: [java, go]
  condition: external_input_before_sink
  requirement: must
  violation_risk: high
```

### 4.9 C4 案例卡片化 -> `VulnCaseCard`

实现方式：

- 仅处理 `case` 类型 chunk。
- 抽取触发条件、根因、修复方式、排除条件。

输出文件：

- `data/output/kb/case_cards.jsonl`

核心字段：

```json
{
  "case_id": "case-001",
  "trigger_condition": "query built by string concat",
  "root_cause": "no parameterized execution",
  "fix": "replace with prepared statement",
  "exclude_conditions": ["sanitizer exists and verified"]
}
```

### 4.10 C5 向量嵌入 -> `VectorRecord`

实现方式：

- 仅处理 `principle` 和 `process` 类 chunk。
- 生成 embedding + metadata，用于语义检索。

输出文件：

- `data/output/kb/rag_vectors.jsonl`

核心字段：

```json
{
  "vector_id": "vec-001",
  "chunk_id": "chk-008",
  "embedding": [0.01, -0.03, 0.22],
  "metadata": {"knowledge_type": "principle", "doc_id": "doc-001"}
}
```

### 4.11 D1/D2/D3 入库输出

实现方式：

- `D1 RAG 向量库`：写入 `rag_vectors.jsonl` + `danger_patterns` 的描述文本索引。
- `D2 结构化规则库`：写入 `rules.yaml` + 由 `danger_patterns` 转换来的规则草案。
- `D3 漏洞判例库`：写入 `case_cards.jsonl` + 由 `danger_patterns` 转换来的模式判例。

最小可验收输出：

- `data/output/kb/rag_vectors.jsonl` 存在且条目数 > 0。
- `data/output/kb/rules.yaml` 存在且至少 1 条 `must/should`。
- `data/output/kb/case_cards.jsonl` 存在且条目数 > 0。

## 5. 总编排（先做一个可运行主流程）

```python
def run_offline_pipeline(config):
    fragments = load_historical_fragments(config.fragments_path)     # A1
    docs = load_expert_docs(config.docs_path)                        # A2

    clue_cards = extract_clue_cards(fragments)                       # B1
    generic_patterns = cluster_and_generalize(clue_cards)            # B2
    danger_patterns = build_danger_pattern_entries(generic_patterns) # B3

    chunks = build_semantic_chunks(docs)                             # C1
    classified = classify_chunks(chunks)                             # C2
    rules = extract_structured_rules(classified["constraint"])       # C3
    cases = build_case_cards(classified["case"])                     # C4
    vectors = embed_chunks(classified["principle"] + classified["process"])  # C5

    write_rag_store(vectors, danger_patterns)                        # D1
    write_rule_store(rules, danger_patterns)                         # D2
    write_case_store(cases, danger_patterns)                         # D3
```

## 6. 分阶段开发 + 阶段门禁（必须测试通过）

规则：每个阶段结束都要执行对应测试，全部通过后才允许进入下一阶段。

### 阶段 1：输入归一化与契约层（`A1/A2`）

开发内容：

1. 完成 `pipeline/contracts.py`（核心数据结构）。
2. 完成 `source/load_fragments.py`、`source/load_expert_docs.py`。

检测工作（必须通过）：

- 契约校验测试：字段必填、类型正确、时间格式正确。
- 输入解析测试：`fragments` 与 `expert_docs` 样本可被稳定解析。
- 空输入/脏输入测试：空文件、乱码、缺字段能被安全处理（失败可追踪，不崩溃）。

门禁标准：

- `tests/contracts`、`tests/source` 全绿。
- 生成 `historical_fragments.jsonl`、`expert_documents.jsonl` 且字段合法。

### 阶段 2：中间产物生成（`B1/C1/C2`）

开发内容：

1. 完成 `fragment/clue_extractor.py`（B1）。
2. 完成 `expert_doc/semantic_slicer.py`（C1）。
3. 完成 `expert_doc/block_classifier.py`（C2）。

检测工作（必须通过）：

- `B1` 结构化输出测试：LLM 返回异常时有重试与错误落盘。
- `C1` 切片完整性测试：chunk 不跨语义边界、`doc_id/chunk_id` 唯一。
- `C2` 分类测试：四类标签只允许 `constraint|principle|case|process`，未知类别必须显式失败。

门禁标准：

- `tests/fragment`、`tests/expert_doc/test_semantic_slicer.py`、`tests/expert_doc/test_block_classifier.py` 全绿。
- 生成 `clue_cards.jsonl`、`semantic_chunks.jsonl`、`classified_chunks.jsonl`，且条目数 > 0。

### 阶段 3：知识抽取与入库（`C3/C4/C5 + D1/D2/D3`）

开发内容：

1. 完成 `rule_extractor.py`、`case_card_builder.py`、`vector_embedder.py`。
2. 完成 `store/rag_writer.py`、`store/rule_writer.py`、`store/case_writer.py`。

检测工作（必须通过）：

- `C3` 规则抽取测试：`rules.yaml` 可解析，且 `requirement` 仅允许 `must|should|may`。
- `C4` 案例卡测试：`trigger/root_cause/fix/exclude_conditions` 字段完整。
- `C5` 向量测试：embedding 维度一致、metadata 完整。
- 入库测试：`D1/D2/D3` 写入成功，重复写入不破坏格式。

门禁标准：

- `tests/expert_doc/test_rule_extractor.py`、`test_case_card_builder.py`、`test_vector_embedder.py`、`tests/store` 全绿。
- 生成 `rag_vectors.jsonl`、`rules.yaml`、`case_cards.jsonl` 且结构合法。

### 阶段 4：端到端可运行（`A1 -> D3`）

开发内容：

1. 完成 `pipeline/run_offline_pipeline.py` 总编排。
2. 增加最小 CLI（输入路径、输出路径、dry-run）。

检测工作（必须通过）：

- E2E 冒烟测试：用固定样本跑完整管线并产出全部文件。
- 回归一致性测试：同一输入二次运行，关键字段（ID 格式、分类标签）稳定。
- 失败路径测试：单模块失败时主流程能报告失败阶段和错误原因。

门禁标准：

- `tests/pipeline/test_run_offline_pipeline.py` 全绿。
- 一键执行后可看到 `frag/doc/kb` 三类产物，且可被读取。

### 阶段 5：效果优化（`B2/B3`）

开发内容：

1. 加强 `B2` 聚类质量（阈值策略、代表样本选择）。
2. 完善 `B3` 检测提示与误报排除条件。
3. 做 schema 稳定化（字段冻结 + 向后兼容）。

检测工作（必须通过）：

- 聚类回归测试：核心样本簇不发生不可解释漂移。
- 模式条目质量测试：每条 `DangerPatternEntry` 必须含描述、检测提示、排除条件。
- 向后兼容测试：旧版本输出仍可被当前 reader 解析。

门禁标准：

- `tests/fragment/test_pattern_clusterer.py`、`test_pattern_library_builder.py`、`tests/contracts/test_compatibility.py` 全绿。
- 对比基线样本，模式可读性和可复用性不下降。

## 7. 测试执行建议（统一入口）

建议统一测试入口，避免漏测：

- 快速检查：`pytest tests/contracts tests/source -q`
- 阶段检查：按阶段目录运行 `pytest tests/<stage> -q`
- 全量门禁：`pytest tests -q`
- E2E 门禁：`pytest tests/pipeline/test_run_offline_pipeline.py -q`

推荐在 CI 中配置：`全量门禁` 必须通过后才允许合并。

## 8. 当前“完成定义”（DoD）

满足以下条件即视为当前版本完成：

- 阶段 1~4 的门禁测试全部通过。
- 用真实样本可完整跑通 `A1 -> ... -> D3`。
- `frag/doc/kb` 三类输出文件全部生成且结构合法。
- 能从 `D1/D2/D3` 查询到与输入样本对应的知识条目。
