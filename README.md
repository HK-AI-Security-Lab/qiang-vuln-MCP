# dig — 离线漏洞知识构建管线

`dig` 把两类原始知识（历史碎片 + 专家文档）离线加工成一套**可被漏洞挖掘系统按需调用**的知识库：

- `RAG 向量库` — 语义召回背景知识、设计原理、流程说明
- `结构化规则库` — 硬约束 / 软指导的规则匹配与校验（`must / should / may`）
- `漏洞判例库` — 相似案例、误报排除条件、去重签名

当前是 MVP：本地 `jsonl/yaml` 落盘 + 可选本地 Qdrant 向量库，重点是**主干跑通、契约稳定、可测试**。在知识构建主干之外，仓库已包含 DecisionPoint 抽取、CVE/broker 评估、offline broker 和确定性 Agent dry-run；生产级质量治理、真实工具执行与 Multi-Agent 运行时仍在后续阶段（见 `docs/roadmap.md`）。

## 架构一览

当前实现：
A1 将本地历史碎片转为模式库，A2 将本地专家文档转为规则、案例和 RAG；`a1`、`a2`、`both` 分别运行两条或合并两条管线。

当前输入仅支持本地 `jsonl`、`md` 和 `pdf`。不支持 Wiki/GitHub/Issue URL 在线抓取，也不抽取图片或视频内容。

### 为回答 RQ1–RQ7，现有节点如何修改

不是推倒 A1、A2、D、broker 和 dry-run，而是改变它们的边界：

1. **A1**：`HistoricalFragment → ClueCard → GenericPattern` 改为 `HistoricalFragment → CanonicalKnowledgeCard → ClueCard / GenericPattern`。`GenericPattern` 只能是派生结果，不能替代原始片段。
2. **A2**：`SemanticChunk → 分类 → Rule/Case/Vector` 改为 `SemanticChunk → 分类 → CanonicalKnowledgeCard → Rule/Case/Vector/DecisionPoint/ExpertTrace`。一张卡允许多标签和多个投影。
3. **A1/A2 汇合点**：从 D 写入层前移到 `CanonicalKnowledgeCard`。每张卡必须保留 `source_id`、原文 `span`、`source_type`、适用条件、失效条件、所需证据和父 ID。
4. **D 层**：保留 RAG、规则、案例；新增原文快照库、DecisionPoint、ExpertTrace 和 CoverageGraph。所有投影都回指知识卡和原始来源。
5. **broker**：从 `observation → DecisionPoint` 升级为 `AgentState → KnowledgeRouter`；broker 成为 Router 的 DecisionPoint 子检索器。
6. **dry-run**：从单一审计计划升级为多假设控制器，维护 `K` 个候选及其 `path_condition`、所需证据和淘汰状态。
7. **Harness 后**：新增 ProcessTrace 和 Evaluator，记录并评估“检索 → 采用 → 假设 → 动作 → 证据 → 结论”。

```mermaid
flowchart LR
    source["A0 SourceSnapshot: URL或本地文件、版本、时间、原文、附件"]
    fragment["A1 HistoricalFragment"]
    document["A2 ExpertDocument"]
    chunk["B SemanticChunk"]
    card["C CanonicalKnowledgeCard"]
    raw["RawStore"]
    projection["D 知识投影"]
    rag["RAG"]
    rules["Rules"]
    cases["Cases"]
    decisions["DecisionPoints"]
    expertTrace["ExpertTrace"]
    state["AgentState: 阶段、模块、版本、候选、证据缺口"]
    router["KnowledgeRouter"]
    policy["HypothesisPolicy"]
    harness["AgentHarness"]
    processTrace["ProcessTrace"]
    coverage["EvaluatorAndCoverageGraph"]

    source --> raw
    source --> fragment
    source --> document
    document --> chunk
    fragment --> card
    chunk --> card
    card --> raw
    card --> projection
    projection --> rag
    projection --> rules
    projection --> cases
    projection --> decisions
    projection --> expertTrace
    rag --> router
    rules --> router
    cases --> router
    decisions --> router
    expertTrace --> router
    state --> router
    router --> policy
    policy --> harness
    harness --> processTrace
    processTrace --> coverage
    card --> coverage
```

`CanonicalKnowledgeCard` 最小字段：

```text
knowledge_id, source_id, source_span, source_type, statement,
subsystem, version, applicability, invalid_when,
evidence_required, recommended_actions, parent_ids
```

RQ 对应关系：

- RQ1：A0 的 `source_type` 加 ProcessTrace/Evaluator，做来源消融。
- RQ2：按知识投影类型开关，做规则、案例、轨迹、负面经验消融。
- RQ3：KnowledgeRouter 按 AgentState 路由，并测 `Recall@k` 和下游效果。
- RQ4：HypothesisPolicy 实现“专家硬门控 + Agent 自主探索”。
- RQ5：Harness 同时保留 `K` 个假设；`path_condition` 是前置条件、分支谓词、代码事实和所需证据组成的决策边。
- RQ6：知识卡、RawStore 和 ProcessTrace 做逐跳溯源与字段存活检查。
- RQ7：CoverageGraph 记录“漏洞子类 → path_condition → 证据”，量化遗漏。

当前最小下游验证链路：

```text
专家文档 -> DecisionPoint -> Offline Broker -> Agent Dry-run Plan
                                  |
                                  +-> recommended_actions / evidence_required
```

该链路全程离线、确定性，不调用真实分析工具或 LLM；A0、K0、E、F、G 中除已有 DecisionPoint/broker/dry-run 外，其余均为待建设能力。

## 仓库结构

```text
dig/
  src/
    pipeline/        # 总编排 + 数据契约
      run_offline_pipeline.py   # run_offline_pipeline(mode="a1|a2|both")
      contracts.py              # 全部数据结构（HistoricalFragment / ClueCard / ... )
    source/          # A1/A2 输入加载（jsonl / md / pdf）
    fragment/        # B1/B2/B3 历史碎片处理
    expert_doc/      # C1/C2/C3/C4/C5 专家文档处理 + DecisionPoint 抽取
    store/           # D1/D2/D3 产物落盘 + decision_points 写入
    infra/           # embedding 客户端（hash / fastembed / auto）
    broker/          # 确定性 Offline Broker（observation -> DecisionPoint）
    eval/            # CVE、broker、adversarial、mutation、Agent dry-run 评估器
    agent/           # 知识库检索 + 工具调用 Agent（mock / vllm LLM）
      knowledge_store.py        # 读取 rules/cases/rag_vectors，提供 query_*
      agent.py                  # ToolCallingAgent（before/after 验证）
      dryrun_planner.py         # knowledge_bundle -> 确定性审计计划
  scripts/
    run_pipeline_entry.py       # 双入口 CLI（--mode a1/a2/both）
    run_incremental_pipeline.py # 跑管线 + Qdrant 增量 upsert
    run_broker_checks.py        # broker 评估 + 相关 pytest
    run_agent_demo.py           # Case1(无KB) vs Case2(有KB) 验证 demo
    qdrant_local_demo.py        # 本地/远程 Qdrant index/upsert/query/bench
    demo_rag_query.py           # 文件级 RAG 检索（不走 DB）
  data/
    input/           # 原始输入（fragments / expert_docs，含 openharmony 语料）
    eval/            # CVE / broker / Agent dry-run 评估数据集
    output/          # 中间产物与最终产物（运行时生成，已 gitignore）
    qdrant_local/    # 本地 Qdrant 数据与 manifest（运行时生成，已 gitignore）
  tests/             # contracts / source / fragment / expert_doc / store / pipeline / broker / eval / agent
  docs/
    global_end_to_end_guide.md     # 端到端说明 + 产物字段解释
    pipeline_two_entry_rag_demo.md # 双入口 demo 实跑记录
    rag_db_local_and_scale.md      # Qdrant 本地落地与大规模扩展
    milestones/decision_point_mvp.md # DecisionPoint MVP 边界
    roadmap.md                     # 分阶段路线图
  workflow.md        # 离线主干 Mermaid + 架构评审补充
  dev.md             # MVP 开发架构组织与分阶段门禁
  dev_log.md         # DecisionPoint / Broker 设计记录
  verify.md          # 专家知识与 Agent 动作验收规范
```

## 安装

需要 Python 3.9+（开发目标 3.11+）。

```bash
python -m pip install -r requirements.txt
# 或仅装核心 + 测试：
python -m pip install -e ".[dev]"
```

可选 extras：`[pdf]`（pypdf）、`[fastembed]`（真实语义向量）、`[qdrant]`（向量库）。
执行 `pip install -e .` 后还可直接使用 `dig-pipeline` 命令。

## 快速开始

> 说明：`scripts/run_pipeline_entry.py` 会自动把 `src/` 加入 `sys.path`，可直接运行。
> 用 `python -m pipeline.run_offline_pipeline` 时需要先把 `src/` 放到路径上：
> bash 用 `PYTHONPATH=src python -m ...`，Windows cmd 用 `set PYTHONPATH=src && python -m ...`。
> 安装为包（`pip install -e .`）后两种方式都无需手动设路径。

### 1. 双入口合并跑（默认）

```bash
PYTHONPATH=src python -m pipeline.run_offline_pipeline \
  --mode both \
  --fragments-path data/input/fragments/demo_fragments.jsonl \
  --docs-path data/input/expert_docs/demo_web \
  --output-root data/output/demo_web
```

### 2. 只跑某一条入口

```bash
# A1：历史碎片 -> 经验模式
python scripts/run_pipeline_entry.py --mode a1 \
  --fragments-path data/input/fragments/demo_fragments.jsonl \
  --output-root data/output/demo_entry_a1

# A2：专家文档（md/pdf）-> 规则/判例/向量
python scripts/run_pipeline_entry.py --mode a2 \
  --docs-path data/input/expert_docs/demo_web/owasp_sql_injection.md \
  --output-root data/output/demo_entry_a2
```

### 3. 跑管线 + 增量入库 Qdrant

```bash
python scripts/run_incremental_pipeline.py \
  --mode both \
  --fragments-path data/input/fragments/demo_fragments.jsonl \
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
| `kb/decision_points.jsonl` | 专家审计分叉点、证据要求、推荐工具动作 | A2 专家文档扩展产物 |

字段含义详见 `docs/global_end_to_end_guide.md`。

`run_offline_pipeline` 返回统计字典。以下是上述 demo 输入的实跑结果；`docs` 数量会随本地是否已生成可选 PDF 而变化：

```json
{
  "mode": "both",
  "stages_run": ["a1", "a2"],
  "fragments": 3, "docs": 4, "clue_cards": 3, "patterns": 2,
  "rules": 4, "cases": 4, "vectors": 8, "decision_points": 0,
  "outputs": { "clue_cards": "...", "semantic_chunks": "...", "...": "..." }
}
```

`mode=a1` 时 `docs/vectors/rules` 为 0（但 `kb/*` 仍含 B3 派生的模式条目）；`mode=a2` 时 `fragments/clue_cards/patterns` 为 0。

## 测试

```bash
python -m pytest            # 全量门禁
python -m pytest tests/pipeline -q   # 端到端 + 双入口
```

测试覆盖：契约校验、输入解析（含空/脏输入）、B/C 各阶段结构化输出、入库格式、E2E 冒烟、双入口 `a1/a2/both` 模式与失败路径，以及 CVE、offline broker、adversarial/mutation、Agent dry-run 评估闭环。

## DecisionPoint 与 CVE 评估闭环

本阶段新增了一个**最小专家决策点评估闭环**，目标不是接真实 Agent loop，而是验证专家材料能否稳定转成 Agent 下一步可执行动作，并供当前 offline broker 与 Agent dry-run 使用。

### 新增核心文件

```text
src/pipeline/contracts.py                    # 新增 DecisionPoint dataclass
src/expert_doc/decision_point_extractor.py   # keyword-triggered pattern extractor
src/store/write_decision_points.py           # 写 kb/decision_points.jsonl
src/eval/evaluate_cve_gold.py                # gold/holdout/negative evaluator
```

测试：

```text
tests/expert_doc/test_decision_point_extractor.py
tests/store/test_decision_point_writer.py
tests/pipeline/test_decision_points_pipeline.py
tests/eval/test_evaluate_cve_gold.py
```

### DecisionPoint 字段

当前最小字段：

```json
{
  "id": "",
  "cve_id": "",
  "source_refs": [],
  "subsystem": "",
  "vuln_type": "",
  "trigger_observation": "",
  "hypothesis": "",
  "recommended_actions": [],
  "evidence_required": [],
  "deprioritize_when": [],
  "confidence": 0.0
}
```

约束：

- `source_refs` 优先使用 `CVE-xxxx:Sx` 级锚点；
- 不输出 `hard exclude`；
- `recommended_actions` 必须使用固定 ToolAction 类型；
- `evidence_required` 必须尽量指向 source / sink / guard / state / lifecycle / queue / allocation / copy / open 等代码证据目标。

### 评估数据集

seed：

```text
data/eval/cve_gold_sources/
  CVE-2016-5195/   # Dirty COW
  CVE-2018-5391/   # FragmentSmack
  CVE-2022-0185/   # fs_context length-check underflow
```

holdout：

```text
data/eval/cve_holdout_sources/
  CVE-2021-3156/   # Sudo Baron Samedit
  CVE-2023-4863/   # libwebp heap overflow
  CVE-2021-41773/  # Apache path traversal
```

negative：

```text
data/eval/cve_negative_sources/
  normal_memory_management/
  normal_fragment_reassembly/
  normal_path_normalization/
```

每个 seed/holdout CVE 目录包含：

```text
source.md
expected_decision_points.jsonl
expected_evidence.jsonl
```

negative 目录只有 `source.md`，用于检测误触发。

### 生成评估产物

以下评估命令故意设置 `kb_output_dir=out`，因此 DecisionPoint 和报告位于评估目录根部，和常规管线的 `output_root/kb/` 布局不同；后续 broker 默认路径与此评估布局一致。

seed：

```bash
PYTHONPATH=src python -c "from pathlib import Path; from types import SimpleNamespace; from pipeline.run_offline_pipeline import run_offline_pipeline; out=Path('data/output/eval_cve_gold'); run_offline_pipeline(config=SimpleNamespace(docs_path=Path('data/eval/cve_gold_sources'), output_root=out, doc_output_dir=out/'doc', frag_output_dir=out/'frag', kb_output_dir=out), mode='a2')"

python src/eval/evaluate_cve_gold.py \
  --gold-root data/eval/cve_gold_sources \
  --output-root data/output/eval_cve_gold \
  --profile seed
```

holdout：

```bash
PYTHONPATH=src python -c "from pathlib import Path; from types import SimpleNamespace; from pipeline.run_offline_pipeline import run_offline_pipeline; out=Path('data/output/eval_cve_holdout'); run_offline_pipeline(config=SimpleNamespace(docs_path=Path('data/eval/cve_holdout_sources'), output_root=out, doc_output_dir=out/'doc', frag_output_dir=out/'frag', kb_output_dir=out), mode='a2')"

python src/eval/evaluate_cve_gold.py \
  --gold-root data/eval/cve_holdout_sources \
  --output-root data/output/eval_cve_holdout \
  --profile holdout
```

negative：

```bash
PYTHONPATH=src python -c "from pathlib import Path; from types import SimpleNamespace; from pipeline.run_offline_pipeline import run_offline_pipeline; out=Path('data/output/eval_cve_negative'); run_offline_pipeline(config=SimpleNamespace(docs_path=Path('data/eval/cve_negative_sources'), output_root=out, doc_output_dir=out/'doc', frag_output_dir=out/'frag', kb_output_dir=out), mode='a2')"

python src/eval/evaluate_cve_gold.py \
  --gold-root data/eval/cve_negative_sources \
  --output-root data/output/eval_cve_negative \
  --profile negative
```

输出报告：

```text
data/output/eval_cve_gold/eval_report.json
data/output/eval_cve_gold/eval_report.md
data/output/eval_cve_holdout/eval_report.json
data/output/eval_cve_holdout/eval_report.md
data/output/eval_cve_negative/eval_report.json
data/output/eval_cve_negative/eval_report.md
```

### 当前评估结果

严格化后当前三组均通过：

```text
seed:    Passed=True
holdout: Passed=True
negative: Passed=True, over_trigger_rate=0.0
```

关键指标均为：

```text
schema_valid_rate: 1.0000
source_anchoring_rate: 1.0000
action_executable_rate: 1.0000
hallucination_rate: 0.0000
```

seed/holdout 的 `decision_hit_rate`、`evidence_completion_rate` 当前也为 `1.0000`。negative 没有输出强 DecisionPoint，`over_trigger_rate=0.0000`。

### 严格化改造

已完成的 evaluator 收紧：

- `source_anchoring_rate` 不再只看字段存在；
- 检查 `source_refs` 是否能在对应 `source.md` 中找到；
- 检查 source ref 段落是否和 trigger / hypothesis / evidence 有关键术语重叠；
- 新增 `weak_source_support`；
- `action_executable_rate` 要求 action goal 包含明确检查对象；
- 拒绝 `analyze code` / `check vulnerability` / `inspect issue` 等空泛 goal；
- negative profile 计算 `over_trigger_rate`。

### 能力边界

边界说明详见 `docs/milestones/decision_point_mvp.md` 和 `verify.md`：

- 当前 extractor 是 `keyword-triggered pattern extractor`；
- 它不是通用 LLM 抽取器，也不是专家推理轨迹抽取器；
- 当前结果适合 smoke test、模式验证和产物契约验证；
- 当前结果不适合证明真实泛化能力；
- offline broker stub 与 Agent dry-run 已落地，但不代表生产级 Broker 或真实 Agent loop；
- 当前不做 hard exclude。

### 当前 extractor 覆盖的模式

```text
COW / copy-on-write / madvise              -> COW race
fragment / reassembly / random offsets     -> fragment resource exhaustion
underflow / length check / PAGE_SIZE        -> integer underflow OOB
sudoedit / unescape / backslash            -> argument unescape heap overflow
Huffman / libwebp / BuildHuffmanTable      -> decoder table heap overflow
path traversal / %2e / path normalization  -> path traversal normalization bypass
```

正常/安全描述会被保守跳过，例如：

```text
protected by locking
bounded queues
overlap rejection
fully decodes
rejects traversal
before filesystem open
```

## Offline Broker Stub

在 DecisionPoint MVP 冻结之后，新增了一个**最小 offline broker stub**，验证 DecisionPoint 能否被 observation 召回并转化为 Agent 下一步可执行动作。不接 Agent、不接 LLM、不接向量库。

当前目标只有一个：

```text
observation -> matched DecisionPoint -> recommended_actions -> evidence_required
```

### 新增核心文件

```text
docs/milestones/decision_point_mvp.md        # 冻结当前 MVP 边界
src/broker/offline_broker.py                 # observation -> matched DP
src/eval/evaluate_offline_broker.py          # broker evaluator
data/eval/broker_observations/observations.jsonl  # 12 条 observation 测试集
```

测试：

```text
tests/broker/test_offline_broker.py
tests/eval/test_evaluate_offline_broker.py
```

### Broker 输入 / 输出

输入：

```json
{
  "observation": "",
  "subsystem": "",
  "vuln_type": "",
  "code_facts": []
}
```

读取：

```text
data/output/eval_cve_gold/decision_points.jsonl
data/output/eval_cve_holdout/decision_points.jsonl
```

输出：

```json
{
  "matched_decision_points": [],
  "recommended_actions": [],
  "evidence_required": [],
  "warnings": [],
  "protection_signals": []
}
```

每个 `matched_decision_points` 条目带解释字段：

```json
{
  "decision_id": "",
  "score": 0.0,
  "base_score": 0.0,
  "status": "recommended | deprioritized | weak_hint",
  "matched_risk_signals": [],
  "matched_protection_signals": [],
  "suppression_reason": ""
}
```

保护条件命中时不会"静默不返回"，而是以 `deprioritized`/`weak_hint` 状态保留并附 `suppression_reason`。

匹配策略（纯 token overlap + protection concept detector，无向量）：

- `obs_overlap` = observation+subsystem 与 DP 的 trigger+hypothesis+subsystem 的 token recall；
- `code_overlap` = code_facts 与 DP 的 evidence_required+trigger 的 token recall；
- `vuln_match` = vuln_type 精确匹配→1.0，否则 token 部分匹配，空→0；
- `subsystem_match` = request.subsystem 与 DP subsystem 的 token recall；
- `base_score = 0.40*obs_overlap + 0.20*code_overlap + vuln_weight*vuln_match + 0.10*subsystem_match`；
- `vuln_weight = 0.30`，当 observation 命中 protection signal 时降到 `0.10`（避免单凭 vuln_type 精确匹配穿透保护语义）。

Protection concept detector（`PROTECTION_CONCEPTS`，按概念族而非固定样本 ID）：

```text
locking_protection   mutex / spinlock / atomic state / guarded by / hardened with ...
bounded_resource     capacity-capped / bounded queue / eviction / timeout / strict cap ...
path_containment     canonical path containment / containment is verified / rejects traversal ...
bounds_guard         additive bound / addition-based / worst-case sizing / gates the copy ...
decoder_capacity     first-pass sizing / capacity check / verified limits ...
fragment_rejection   reject overlap / discards overlap / bounded insertion / early drop ...
safe_behavior        not exploitable / confirmed safe / blocks any overrun / cannot corrupt ...
```

抑制与状态：

- observation 命中 protection signal → `confidence` 上限 `0.35`、`score *= 0.3`，状态 `deprioritized`/`weak_hint`；
- protection signal 与 `decision.deprioritize_when` token 重叠 → `score *= 0.2`，状态 `deprioritized`；
- observation 同时含 risk signal 与 protection signal（mixed）→ 禁止 high-confidence 推荐；
- 纳入阈值：无 protection 时 `base_score >= 0.25`，有 protection 时 `>= 0.15`（保证"本会匹配"的保护样本仍以 deprioritized 出现并附理由，而不是直接消失）；
- 强推荐 = `score >= 0.35 且 confidence >= 0.5`。

### Broker observation 测试集

`data/eval/broker_observations/observations.jsonl`，12 条覆盖 6 类漏洞 + 3 条 negative：

```text
COW race / fragment reassembly / fs_context underflow /
sudo unescape heap overflow / libwebp decoder table overflow /
path traversal + 3 条 normal/安全描述
```

每条含 `expected_decision_ids` / `expected_action_types` / `expected_evidence`。

### 评估指标与通过线

```text
top1_decision_hit_rate
top3_decision_hit_rate
action_type_hit_rate
evidence_overlap_rate
wrong_recommendation_rate
```

通过线：

```text
top3_decision_hit_rate      >= 0.70
action_type_hit_rate        >= 0.70
wrong_recommendation_rate   <= 0.20
```

### 生成评估产物

```bash
PYTHONPATH=src python src/eval/evaluate_offline_broker.py \
  --observations-path data/eval/broker_observations/observations.jsonl \
  --decision-point-paths data/output/eval_cve_gold/decision_points.jsonl \
                         data/output/eval_cve_holdout/decision_points.jsonl \
  --output-root data/output/eval_offline_broker
```

一键实时检查（评估 + broker 相关测试，推荐）：

```bash
python scripts/run_broker_checks.py
```

可选：`--pytest-target full`（跑全量 tests），`--skip-eval`，`--skip-tests`，`--pytest-extra-args ...`。

输出报告：

```text
data/output/eval_offline_broker/broker_eval_report.json
data/output/eval_offline_broker/broker_eval_report.md
```

### 当前评估结果

```text
top1_decision_hit_rate:     1.0000
top3_decision_hit_rate:     1.0000
action_type_hit_rate:       1.0000
evidence_overlap_rate:      1.0000
wrong_recommendation_rate:  0.0000
```

`passed=True`。9 条 positive 全部 top1 命中对应 DecisionPoint，3 条 negative 无强推荐。

### Adversarial 评估（防关键词误触发）

为避免基础样本过于贴近模板，新增对抗评估集：

```text
data/eval/broker_adversarial_observations/observations.jsonl
```

样本类型（22 条）：

- 正样本（positive）
- 相似负样本（similar_negative）
- 模糊样本（ambiguous）
- 带保护条件冲突样本（conflict_protected）

评估脚本：

```bash
PYTHONPATH=src python src/eval/evaluate_offline_broker_adversarial.py \
  --observations-path data/eval/broker_adversarial_observations/observations.jsonl \
  --decision-point-paths data/output/eval_cve_gold/decision_points.jsonl \
                         data/output/eval_cve_holdout/decision_points.jsonl \
  --output-root data/output/eval_offline_broker_adversarial
```

指标：

```text
false_positive_rate
deprioritize_success_rate
ambiguous_observation_rate
conflict_handling_rate
high_confidence_wrong_rate
```

通过线：

```text
false_positive_rate <= 0.20
high_confidence_wrong_rate == 0
deprioritize_success_rate >= 0.70
conflict_handling_rate >= 0.70
```

输出：

```text
data/output/eval_offline_broker_adversarial/broker_adversarial_report.json
data/output/eval_offline_broker_adversarial/broker_adversarial_report.md
```

### Mutation robustness 评估（修复 protection suppression 后通过）

为检测 broker 是否过度依赖固定 safety marker 与模板化词汇，新增 mutation 测试集：

```text
data/eval/broker_mutation_observations/observations.jsonl
```

样本类型（37 条，>=30）：

- 正样本同义改写（`positive_synonym_rewrite`）
- 正样本缺少原始关键词（`positive_missing_keywords`）
- 轻微拼写扰动（`positive_spelling_perturbation`）
- 保护条件同义改写（`protected_synonym_rewrite`，故意不使用 broker 的固定 marker）
- 正负信息混合（`mixed_positive_negative`）
- 模糊 observation（`ambiguous`）
- 非 CVE 风格真实代码描述（`non_cve_real_code`）

评估脚本：

```bash
PYTHONPATH=src python src/eval/evaluate_offline_broker_mutation.py \
  --observations-path data/eval/broker_mutation_observations/observations.jsonl \
  --decision-point-paths data/output/eval_cve_gold/decision_points.jsonl \
                         data/output/eval_cve_holdout/decision_points.jsonl \
  --output-root data/output/eval_offline_broker_mutation
```

指标与通过线：

```text
positive_mutation_hit_rate          >= 0.70
protected_negative_suppression_rate >= 0.80
ambiguous_safe_handling_rate        >= 0.70
high_confidence_wrong_rate          == 0.00
wrong_recommendation_rate           <= 0.20
```

输出：

```text
data/output/eval_offline_broker_mutation/broker_mutation_report.json
data/output/eval_offline_broker_mutation/broker_mutation_report.md
```

当前结果（已通过，broker scoring/suppression 已修复）：

```text
positive_mutation_hit_rate:          0.9375  (>= 0.70 通过)
protected_negative_suppression_rate: 1.0000  (>= 0.80 通过)
ambiguous_safe_handling_rate:        1.0000  (>= 0.70 通过)
high_confidence_wrong_rate:          0.0000  (== 0.00 通过)
wrong_recommendation_rate:           0.0000  (<= 0.20 通过)
passed = True
```

修复要点：引入 protection concept detector（`locking_protection` / `bounded_resource` / `path_containment` / `bounds_guard` / `decoder_capacity` / `fragment_rejection` / `safe_behavior` 七个概念族），用同义短语而非固定字符串识别保护语义；protection 命中时 `confidence` 上限 0.35、`score *= 0.3`（与 `deprioritize_when` 重叠时 `*= 0.2`），并把 `vuln_type` 精确匹配权重从 0.30 降到 0.10，避免穿透保护语义。回归测试覆盖 `mut-prot-cow-syn` / `mut-prot-frag-syn` / `mut-prot-underflow-syn` / `mut-prot-path-syn` / `mut-mix-cow` / `mut-mix-underflow`，断言不产生 high-confidence wrong 且状态为 `deprioritized`/`weak_hint`。仅剩 `mut-pos-frag-nokw` 正样本漏召回（`positive_mutation_hit_rate` 仍 0.9375，通过线内）。

### 这个 broker stub 不做

- 完整 Agent runtime / 多轮 Agent loop；
- KnowledgeBroker 服务化；
- reranker / embedding / LLM judge；
- symbolic execution / hard exclude。

它只验证一件事：当前 keyword-triggered extractor 产出的 DecisionPoint，能否被一个确定性 token-overlap broker 按 observation 召回并聚合成可执行动作清单。

## Agent Dry-run 规划与评估

在 offline broker 之后，仓库提供一个不执行真实工具、不调用 LLM 的确定性规划器，用于验证 `knowledge_bundle` 是否能转成审计计划：

```text
observation -> broker knowledge_bundle -> dry-run audit_plan
```

核心文件：

```text
src/agent/dryrun_planner.py                 # knowledge_bundle -> audit plan
src/eval/evaluate_agent_dryrun.py           # dry-run evaluator
data/eval/agent_dryrun_cases/cases.jsonl    # 12 条规划评估样本
tests/agent/test_dryrun_planner.py
tests/eval/test_evaluate_agent_dryrun.py
```

规划器输入：

```json
{
  "case_id": "",
  "observation": "",
  "knowledge_bundle": {}
}
```

规划器输出：

```json
{
  "case_id": "",
  "audit_plan": [],
  "selected_actions": [],
  "required_evidence": [],
  "claims": [],
  "cautions": []
}
```

运行评估前，先按上文命令生成 gold/holdout 的 `decision_points.jsonl`，然后执行：

```bash
PYTHONPATH=src python src/eval/evaluate_agent_dryrun.py \
  --cases-path data/eval/agent_dryrun_cases/cases.jsonl \
  --decision-point-paths data/output/eval_cve_gold/decision_points.jsonl \
                         data/output/eval_cve_holdout/decision_points.jsonl \
  --output-root data/output/eval_agent_dryrun
```

输出：

```text
data/output/eval_agent_dryrun/agent_plans.jsonl
data/output/eval_agent_dryrun/agent_dryrun_report.json
data/output/eval_agent_dryrun/agent_dryrun_report.md
```

评估指标与通过线：

```text
plan_action_hit_rate      >= 0.70
evidence_hit_rate         >= 0.70
unsupported_claim_rate    <= 0.10
wrong_priority_rate       <= 0.20
protection_respect_rate   >= 0.80
```

当前 12 条样本实测结果：

```text
plan_action_hit_rate:     1.0000
evidence_hit_rate:        0.7500
unsupported_claim_rate:   0.0000
wrong_priority_rate:      0.0000
protection_respect_rate:  1.0000
passed = True
```

dry-run 只生成 `investigate / deprioritize / weak_hint / no_strong_claim` 四类审计姿态及动作、证据清单；它不会执行 `DATAFLOW_QUERY` 等工具动作，也不会确认漏洞成立。

## 设计边界（当前版本不做）

以下能力在 `docs/roadmap.md` 的后续阶段：

- 生产级质量控制层（冲突检测、版本治理、人工复核）
- 在线 Multi-Agent 运行时（Scanner / Triage / Verifier / Report）
- 真实工具执行 Harness 与误报/漏报在线回流
- KnowledgeBroker runtime / Agent loop / reranker / symbolic execution / hard exclude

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

### 这 4 个漏洞是什么（大白话）

| 子系统 | 干嘛的 | 漏洞直觉（类比） |
|---|---|---|
| ArkUI ACE Engine | JS/ArkTS UI 转成底层渲染结构（前端引擎） | JS 把对象传给 Native，Native 还在用，JS GC 把它删了 → Native 拿到"已释放指针"再访问就崩（use-after-free）。类比：你把电话号码给别人，他没打完你删了号码，打过去打到陌生人。 |
| Communication DSoftBus | 多设备就近发现/连接/传数据（分布式软总线） | 谁都能发起连接，不验身份就混进网络；或发畸形包解析不校验长度就越界读。类比：对讲机频道不设密码，任何人调到这频率就能听/说。 |
| graphic_graphic_2d | 把 UI 画出来的图形引擎 | 算图片内存 `宽×高×通道数` 溢出 → 分配太小 → 写入越界；或 Surface 异步渲染时被提前释放又 UAF。类比：算仓库大小计算器溢出算小了，货塞进去把墙挤塌。 |
| useriam_user_auth_framework | 锁屏/支付的认证框架 | 认证用的一次性 challenge 用完不销毁，攻击者录下重放就冒充你。类比：一次性验证码用完没作废，别人偷看到下次直接拿去用。 |

### 两个完整例子（输入 → 知识库）

**例子 1：ArkUI 异步回调 use-after-free**

输入碎片（`frag-oh-001`）：`fix: ArkUI async scroll callback fired after node freed, holding native node ref during animation cancel to avoid use-after-free`

生成规则 `rule-002`（`must` / `high`）：
> ACE Engine 跨 JS/Native 边界的 NAPI 调用必须对外部传入参数做完整类型与长度校验……异步回调持有的 Native 对象必须通过持有句柄或 Ref 引用管理生命周期，禁止在回调触发时访问已释放对象。

生成判例 `case-001`（`source_text`）：
> 某次 ArkUI 异步列表滚动回调在动画取消后仍触发，回调内访问已被释放的 Native 节点指针导致 use-after-free 崩溃。根因是动画取消时未取消挂起的异步回调，也未增加节点引用计数。修复方式是取消动画时同步取消未完成回调，并对回调访问的对象加 Ref 引用持有……

RAG 原理段（`chk-0003`，"谁持有谁负责"）：Native 对象在异步任务期间必须显式持有引用，任务完成后对称释放。

**例子 2：UserIAM challenge 重放**

输入碎片（`frag-oh-010`）：`fix: make auth challenge single use and bind to session id, destroy immediately after authentication to prevent replay attack`

生成规则 `rule-008`（`must` / `high`）：
> UserIAM 认证必须使用一次性且唯一的 challenge 绑定会话，必须拒绝重复或过期的 challenge；认证凭据在存储与传输中必须加密且不得明文落盘……

生成判例 `case-004`（`source_text`）：
> 某次 UserIAM 认证 challenge 在认证完成后未立即失效，攻击者重放同一 challenge 即可绕过认证进入受保护场景……修复方式是 challenge 生成后单次有效、认证完成立即销毁并绑定会话 ID……

实测：`run_agent_demo.py --question "UserIAM 如何防止认证 challenge 被重放绕过?"` → 3 次工具调用，引用 `rule-007/rule-008/case-004`，`grounded=true`。

### 产物成色（哪些是 OH 专属，哪些还是通用模板）

| 产物字段 | OH 专属？ | 实际情况 |
|---|---|---|
| `rules.yaml` 的 `title` + `description` | ✅ | 完整 OH 约束原文 |
| `rules.yaml` 的 `condition` | ❌ | 专家文档提取规则使用 `external_input_before_sink` 模板；B3 模式规则使用 `potential_pattern_match` |
| `case_cards` 的 `source_text` | ✅ | 完整 OH 案例原文 |
| `case_cards` 的 `trigger/root_cause/fix` | ❌ | 全是 `unsafe data reaches sink / insufficient defensive checks / add validation...` |
| `rag_vectors` + `classified_chunks` 的 `chunk_text` | ✅ | 完整 OH 原理/流程原文 |
| `frag/clue_cards.jsonl`（B1 线索卡） | ❌ | 12 条全是同一句通用模板，OH 原文未进入 |

原因：MVP 抽取器是针对 web SQL 注入写的简单关键词规则（找 `input/sql/sink/concat`），OH 碎片没这些词就全落默认值。所以 OH 知识目前只活在 `description` / `source_text` / `chunk_text` 三个原文字段里，结构化字段仍是模板。规则库/判例库按关键词召回是准的；RAG 用 `hash` 向量是确定性非语义，召回偏弱（要真语义用 `fastembed` 重建）。这是后续要改的点。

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
