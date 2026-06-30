# 全局实现说明（端到端）

## 1. 仓库结构与模块职责

## 1.1 目录结构（核心）

```text
dig/
  src/
    pipeline/        # 总编排与契约
    source/          # A1/A2 输入加载（jsonl/md/pdf）
    fragment/        # B1/B2/B3 历史碎片处理
    expert_doc/      # C1/C2/C3/C4/C5 专家文档处理
    store/           # D1/D2/D3 产物落盘
    infra/           # embedding 客户端（hash/fastembed/auto）
  scripts/
    run_pipeline_entry.py       # 双入口执行（a1/a2/both）
    run_incremental_pipeline.py # 跑管线 + Qdrant 增量 upsert
    qdrant_local_demo.py        # 本地/远程 Qdrant index/upsert/query/bench
    demo_rag_query.py           # 文件级 RAG 检索（不走 DB）
  data/
    input/           # 原始输入（fragments / expert_docs）
    output/          # 中间产物与最终产物
    qdrant_local/    # 本地 Qdrant 数据与 manifest
  docs/
    global_end_to_end_guide.md  # 你现在看的这份全局说明
```

## 1.2 模块说明（按代码职责）

- `src/source`
  - `load_fragments.py`：读取历史碎片 `jsonl/json`，标准化为 `HistoricalFragment`
  - `load_expert_docs.py`：读取 `md/pdf`，标准化为 `ExpertDocument`
- `src/fragment`
  - `clue_extractor.py`：把历史碎片抽成 `ClueCard`
  - `pattern_clusterer.py`：把线索聚类成 `GenericPattern`
  - `pattern_library_builder.py`：产出可复用 `DangerPatternEntry`
- `src/expert_doc`
  - `semantic_slicer.py`：语义切片，产出 `SemanticChunk`
  - `block_classifier.py`：分类到 `constraint/principle/case/process`
  - `rule_extractor.py`：抽取结构化规则
  - `case_card_builder.py`：抽取经验卡（判例）
  - `vector_embedder.py`：调用 embedding provider 生成向量
- `src/store`
  - `rag_writer.py`：写 `rag_vectors.jsonl`
  - `rule_writer.py`：写 `rules.yaml`
  - `case_writer.py`：写 `case_cards.jsonl`
- `src/infra/embedding_client.py`
  - `hash`：离线快速、低成本
  - `fastembed`：真实语义向量（当前实测 `BAAI/bge-small-en-v1.5`, 384维）
  - `auto`：优先真实模型，失败回退 hash

## 2. 端到端数据流（Mermaid）

```mermaid
flowchart LR
    subgraph a1Input [A1历史碎片入口]
      fragmentsJsonl[fragments_jsonl]
    end

    subgraph a2Input [A2专家文档入口]
      expertDocs[expert_docs_md_or_pdf]
    end

    fragmentsJsonl --> b1Clue[B1_clue_extractor]
    b1Clue --> b2Cluster[B2_pattern_clusterer]
    b2Cluster --> b3Pattern[B3_pattern_library_builder]

    expertDocs --> c1Slice[C1_semantic_slicer]
    c1Slice --> c2Classify[C2_block_classifier]
    c2Classify --> c3Rule[C3_rule_extractor]
    c2Classify --> c4Case[C4_case_card_builder]
    c2Classify --> c5Embed[C5_vector_embedder]

    b3Pattern --> d1Rag[D1_rag_writer]
    c5Embed --> d1Rag
    b3Pattern --> d2Rule[D2_rule_writer]
    c3Rule --> d2Rule
    b3Pattern --> d3Case[D3_case_writer]
    c4Case --> d3Case

    d1Rag --> ragFile[rag_vectors_jsonl]
    d2Rule --> rulesFile[rules_yaml]
    d3Case --> caseFile[case_cards_jsonl]

    ragFile --> qdrantUpsert[qdrant_incremental_upsert]
    qdrantUpsert --> qdrantStore[qdrant_collection]
```

图解（按阅读顺序）：

这张图可以理解成“两条输入流水线，最后在写入层汇合”。

- A1（左侧，历史碎片入口）
  - `fragments_jsonl` -> `B1_clue_extractor` -> `B2_pattern_clusterer` -> `B3_pattern_library_builder`
  - 这条线主要产出“历史模式/经验模式”（`DangerPatternEntry`）
- A2（右侧，专家文档入口）
  - `expert_docs_md_or_pdf` -> `C1_semantic_slicer` -> `C2_block_classifier`
  - 分类后分三路：
    - -> `C3_rule_extractor`（抽规则）
    - -> `C4_case_card_builder`（抽案例/经验卡）
    - -> `C5_vector_embedder`（做向量）
- D 层（写入层，A1+A2 融合）
  - `D1_rag_writer`：接收 `B3` + `C5`，写 `rag_vectors.jsonl`
  - `D2_rule_writer`：接收 `B3` + `C3`，写 `rules.yaml`
  - `D3_case_writer`：接收 `B3` + `C4`，写 `case_cards.jsonl`
- 入库（检索层）
  - `rag_vectors.jsonl` -> `qdrant_incremental_upsert` -> `qdrant_collection`
  - 只有向量数据进入 Qdrant；规则和经验卡仍以文件形态保留

运行模式怎么对应这张图：

- `mode=a1`：只走左侧 A1 线
- `mode=a2`：只走右侧 A2 线
- `mode=both`：两条线都跑，在 D 层汇合（推荐默认）

## 3. 真实案例：PDF 输入到知识库输出

输入 PDF（A2）：

- [owasp_sql_injection.pdf](../data/input/expert_docs/demo_web/owasp_sql_injection.pdf)

对应输出文件（已实跑）：

- 切片结果：[semantic_chunks.jsonl](../data/output/real_embed_pdf_demo/doc/semantic_chunks.jsonl)
- 分类结果：[classified_chunks.jsonl](../data/output/real_embed_pdf_demo/doc/classified_chunks.jsonl)
- RAG 向量：[rag_vectors.jsonl](../data/output/real_embed_pdf_demo/kb/rag_vectors.jsonl)
- 规则库：[rules.yaml](../data/output/real_embed_pdf_demo/kb/rules.yaml)
- 经验卡库：[case_cards.jsonl](../data/output/real_embed_pdf_demo/kb/case_cards.jsonl)

本次 PDF-only 运行统计：

- `docs=1, rules=1, cases=1, vectors=2`
- Qdrant 增量：`total_points=2, upserted=2, deleted=0, vector_size=384`

## 4. 产物格式 + 字段解释（可读版）

你提到“规则看不懂”，这里按字段解释每个文件。

## 4.1 切片结果 `semantic_chunks.jsonl`

```json
{
  "chunk_id": "chk-0002",
  "doc_id": "doc-0001",
  "section": "Constraint",
  "chunk_text": "Applications must not concatenate untrusted input..."
}
```

- `chunk_id`：切片唯一 ID
- `doc_id`：来源文档 ID
- `section`：切片所属章节（对分类很重要）
- `chunk_text`：真实文本内容（后续分类/抽取/向量化都依赖它）

一个真实样例（来自已实跑产物）：

- 来源文件：`data/output/real_embed_pdf_demo/doc/semantic_chunks.jsonl`

```json
{
  "chunk_id": "chk-0002",
  "doc_id": "doc-0001",
  "section": "Constraint",
  "chunk_text": "Applications must not concatenate untrusted input into SQL query strings.\nDevelopers should use prepared statements and parameterized queries.\nDatabase connections should run with least privilege."
}
```

按字段理解这个切片：

- `chunk_id`：`chk-0002`，后续分类、向量化、入库都会引用它
- `doc_id`：`doc-0001`，表示这段内容来自同一份 OWASP 输入文档
- `section`：`Constraint`，对后续分类结果影响很大（通常会被分到 `constraint`）
- `chunk_text`：这是可执行约束文本，后续会被抽规则并进入检索知识库

## 4.2 分类结果 `classified_chunks.jsonl`

```json
{
  "chunk_id": "chk-0002",
  "knowledge_type": "constraint",
  "reason": "section indicates constraint"
}
```

- `knowledge_type` 可选值：
  - `constraint`：可执行约束（适合抽规则）
  - `principle`：设计原则（适合 RAG 解释）
  - `case`：案例/事故（适合经验卡）
  - `process`：流程步骤（适合 RAG 与审计流程）
- `reason`：为什么分到这一类（便于人工复核）

一个真实样例（来自已实跑产物）：

- 来源文件：`data/output/real_embed_pdf_demo/doc/classified_chunks.jsonl`

```json
{
  "chunk_id": "chk-0003",
  "knowledge_type": "case",
  "reason": "section indicates case"
}
```

按字段理解这个分类结果：

- `chunk_id`：`chk-0003`，可回查到上一步切片原文
- `knowledge_type`：`case`，表示这段会进入经验卡构建流程（`case_card_builder`）
- `reason`：`section indicates case`，说明是基于章节语义直接归类，便于人工核验分类逻辑

## 4.3 RAG 向量 `rag_vectors.jsonl`

```json
{
  "vector_id": "vec-001",
  "chunk_id": "chk-0005",
  "embedding": [ ... 384 dims ... ],
  "metadata": {
    "knowledge_type": "principle",
    "doc_id": "doc-0001",
    "section": "Principle",
    "embedding_provider": "fastembed",
    "embedding_model": "BAAI/bge-small-en-v1.5"
  }
}
```

- `embedding`：用于相似度检索的向量
- `metadata.knowledge_type`：检索后可按类型过滤
- `metadata.doc_id/section`：结果可追溯到源文档
- `metadata.embedding_provider/model`：保证查询时使用一致模型

一个真实样例（来自已实跑产物）：

- 来源文件：`data/output/real_embed_pdf_demo/kb/rag_vectors.jsonl`

```json
{
  "vector_id": "vec-001",
  "chunk_id": "chk-0005",
  "embedding": "[384维向量，文档中省略明细]",
  "metadata": {
    "knowledge_type": "principle",
    "doc_id": "doc-0001",
    "section": "Principle",
    "embedding_provider": "fastembed",
    "embedding_model": "BAAI/bge-small-en-v1.5"
  }
}
```

按字段理解这个向量条目：

- `vector_id`：`vec-001`，向量记录主键，用于 upsert/query 的点位标识
- `chunk_id`：`chk-0005`，把向量和原始文本切片绑定起来
- `embedding`：实际是 384 维浮点向量，用于余弦/点积相似度检索
- `metadata.knowledge_type`：`principle`，检索后可先按知识类型做过滤或重排
- `metadata.embedding_provider/model`：`fastembed + BAAI/bge-small-en-v1.5`，查询时必须保持同模型空间

## 4.4 规则库 `rules.yaml`

```yaml
- rule_id: rule-001
  title: Constraint
  scope:
    language: [generic]
  condition: external_input_before_sink
  requirement: must
  violation_risk: high
```

字段解释（重点）：

- `condition`：规则触发条件（当前是通用模板，后续可换成更细粒度条件）
- `requirement`：规则强度
  - `must`：必须满足（违反应直接高优告警）
  - `should`：建议满足（可中优告警+人工确认）
  - `may`：可选建议（低优提示）
- `violation_risk`：违反后风险等级（`high/medium/low`）
- `scope`：规则适用范围（语言/框架等）

一个真实样例（来自已实跑产物）：

- 来源文件：`data/output/real_embed_pdf_demo/kb/rules.yaml`

```yaml
- rule_id: rule-001
  title: Constraint
  scope:
    language: [generic]
  condition: external_input_before_sink
  requirement: must
  violation_risk: high
```

按字段理解这条规则：

- `rule_id`：`rule-001`，规则唯一编号，方便和告警、审计记录关联
- `condition`：`external_input_before_sink`，表示外部输入在到达危险点前必须被控制
- `requirement`：`must`，违反就应视为硬性问题，不建议降级处理
- `violation_risk`：`high`，代表违反后影响较高，应优先修复
- `scope.language`：`generic`，当前规则是通用模板，可后续细分到语言/框架

## 4.5 经验卡库 `case_cards.jsonl`

```json
{
  "case_id": "case-001",
  "trigger_condition": "unsafe data reaches sink",
  "root_cause": "missing input validation",
  "fix": "add validation and sanitize input before sink",
  "exclude_conditions": ["sanitizer exists and verified"]
}
```

字段解释：

- `trigger_condition`：什么情况下出现这个问题
- `root_cause`：根因，方便归类和复发分析
- `fix`：建议修复动作
- `exclude_conditions`：误报排除条件（满足则不应报）

一个真实样例（来自已实跑产物）：

- 来源文件：`data/output/real_embed_pdf_demo/kb/case_cards.jsonl`

```json
{
  "case_id": "case-001",
  "trigger_condition": "unsafe data reaches sink",
  "root_cause": "missing input validation",
  "fix": "add validation and sanitize input before sink",
  "exclude_conditions": ["sanitizer exists and verified"]
}
```

按字段理解这个案例：

- `case_id`：`case-001`，这条经验卡的唯一编号，方便追踪和引用
- `trigger_condition`：`unsafe data reaches sink`，表示“不可信输入流到了危险执行点（sink）”时触发
- `root_cause`：`missing input validation`，根因是输入校验缺失
- `fix`：`add validation and sanitize input before sink`，修复动作是“进入 sink 前先校验并做净化”
- `exclude_conditions`：`sanitizer exists and verified`，如果链路里已经有并且已验证过的净化器，这条就不该告警（避免误报）

## 5. 本地数据库位置（Qdrant）

本地 Qdrant 数据目录：

- `data/qdrant_local`

增量 manifest（用于判断哪些点需要 upsert/delete）：

- `data/qdrant_local/manifests/vuln_knowledge_real.json`
- `data/qdrant_local/manifests/vuln_knowledge_real_pdf.json`

当前常用 collection：

- `vuln_knowledge_real`（双入口 + real embedding）
- `vuln_knowledge_real_pdf`（PDF-only + real embedding）

这部分怎么理解（实操视角）：

- `data/qdrant_local`：本地向量库根目录，里面是实际索引数据，不建议手动改文件
- `manifests/*.json`：增量同步“对账单”，记录了已入库点位状态，用于判断 upsert/delete
- `vuln_knowledge_real`：日常联调用（双入口）
- `vuln_knowledge_real_pdf`：只测 PDF 流程时用，避免和双入口数据混在一起

## 6. 命令清单（带解释）

## 6.1 一键跑：构建产物 + 增量入库

用途：从原始输入直接更新到 Qdrant（推荐日常用这个）。

输入：

- `fragments-path`：历史碎片目录
- `docs-path`：专家文档目录（支持 md/pdf）

输出：

- `data/output/...` 下全部产物
- `data/qdrant_local` 中 collection 增量更新

命令：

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

关键参数解读（按上面这条命令）：

- `--mode both`：同时跑 A1+A2；若只测专家文档可改成 `a2`
- `--output-root data/output/real_embed_demo`：本次所有中间产物/最终产物都写这里
- `--collection vuln_knowledge_real`：最终 upsert 到这个 collection，查询时要用同名 collection
- `--embedding-provider/model`：建库与查询必须保持同一向量模型，否则召回会漂

怎么看这次运行是否正常：

- 先看产物统计：`rules/cases/vectors` 是否符合预期（不应全是 0）
- 再看增量结果：`upserted` 第一次通常 >0，重复跑同数据可为 0（属正常）
- 若 `deleted` 突然很大：优先检查输入路径、`output-root`、`collection` 是否切错

## 6.2 只做增量 upsert（不重跑抽取）

用途：你已经有 `rag_vectors.jsonl + classified_chunks.jsonl`，只想同步 DB。

命令：

```bash
python scripts/qdrant_local_demo.py \
  --action upsert \
  --db-path data/qdrant_local \
  --collection vuln_knowledge_real \
  --rag-path data/output/real_embed_demo/kb/rag_vectors.jsonl \
  --classified-path data/output/real_embed_demo/doc/classified_chunks.jsonl
```

关键参数解读：

- `--action upsert`：只做“入库同步”，不会重新跑切片/分类/向量化
- `--rag-path` 与 `--classified-path`：必须来自同一批次输出（同一个 `output-root`）
- `--collection`：要和你后续 query 使用的 collection 完全一致

结果解释：

- `upserted=0`：本次没有新增/变更点（增量机制生效）
- `deleted>0`：表示有旧点在新数据中消失，已从 DB 删除

## 6.3 查库（Qdrant）

用途：查“数据库里的真实检索结果”（推荐用于业务验证）。

命令：

```bash
python scripts/qdrant_local_demo.py \
  --action query \
  --db-path data/qdrant_local \
  --collection vuln_knowledge_real \
  --query "how to prevent sql injection with parameterized query" \
  --top-k 5
```

输出会包含：

- `score`：相似度分数
- `chunk_id/doc_id/section`：可追溯来源
- `chunk_text`：命中文本

结果怎么判断“对不对”：

- Top 结果 `section` 应与问题语义匹配（例如防注入问题常命中 `Constraint/Principle`）
- `score` 不看绝对值阈值，优先看 Top1 与 Top3 的相对差距是否明显
- 命中文本如果偏题，优先排查：`collection` 选错、模型不一致、语料未增量入库

## 6.4 文件级 RAG 对比查询（不走 DB）

用途：只验证向量文件本身，不依赖 Qdrant。

命令：

```bash
python scripts/demo_rag_query.py \
  --query "how to prevent sql injection with parameterized query" \
  --rag-path data/output/real_embed_demo/kb/rag_vectors.jsonl \
  --top-k 5
```

这条命令的用途（排障很有用）：

- 用它先验证“向量文件本身”是否可召回正确内容
- 若 `6.4` 结果正常但 `6.3` 异常，问题通常在 DB 层（collection/upsert/filter）
- 若 `6.3` 和 `6.4` 都异常，问题通常在上游（切片/分类/向量化/语料质量）

## 7. 增量机制验证（已跑）

同一批数据连续跑两次：

- 第一次：`upserted=8`
- 第二次：`upserted=0, deleted=0`

结论：不会每次全量重建，适合后续大规模增量处理。

## 8. 下一步（面向大规模）

1. 增加批量语料导入（wiki dump / repo docs / issue 导出）。
2. 增加分片构建任务（按 doc_id 分桶并行向量化）。
3. 迁移到远程 Qdrant（脚本已支持 `--url --api-key`，无需改核心逻辑）。
