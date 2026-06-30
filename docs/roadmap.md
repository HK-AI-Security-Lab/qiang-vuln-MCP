# 路线图（dig）

本路线图按“先主干、再质量、再运行时、再评测”的顺序推进。每个阶段都有明确的**范围**、**退出标准（DoD）**和**不做的事**，避免过早引入复杂度。

当前进度标记：

- **阶段 0–1：已完成**
- **阶段 2–4：后续阶段**

---

## 阶段 0：离线知识主干（MVP，已完成）

**范围**：覆盖 `workflow.md` 离线主干 `SRC -> FRAG/DOC -> KB`。

- A1 历史碎片 -> B1 线索卡 -> B2 模式聚类 -> B3 危险模式条目
- A2 专家文档（md/pdf）-> C1 切片 -> C2 分类 -> C3 规则 / C4 案例卡 / C5 向量
- D1/D2/D3 入库（本地 `jsonl/yaml`）
- `run_offline_pipeline` 正式支持 `mode = a1 | a2 | both`

**退出标准**：

- 阶段 1~4 门禁测试全部通过。
- 用真实样本可完整跑通 `A1 -> ... -> D3`。
- `frag/doc/kb` 三类产物全部生成且结构合法。

**不做**：质量控制、在线 Agent、评测闭环。

---

## 阶段 1：本地向量库与增量（已完成）

**范围**：

- 本地 Qdrant 持久化（`scripts/qdrant_local_demo.py`）。
- `rag_vectors.jsonl` 增量 upsert / delete（manifest 对账）。
- 文件级 RAG 检索 demo（`scripts/demo_rag_query.py`）。
- 真实 embedding（`fastembed`，`BAAI/bge-small-en-v1.5`，384 维）。

**退出标准**：

- 同一批数据二次运行：`upserted=0, deleted=0`。
- 本地查询返回可追溯的 top-k 命中。
- 脚本支持 `--url --api-key` 无缝切远程 Qdrant。

---

## 阶段 2：质量控制层（后续阶段）

> 在候选知识条目入库前增加门禁，避免脏数据/冲突规则污染知识库。这是开放自动入库的前提。

**范围**：

- 去重与归并（同义规则/判例合并）。
- 冲突检测（同一 scope 下 `must` 与 `may` 矛盾、互相排除条件冲突）。
- 置信度评分（来源类型 + 抽取链路稳定性）。
- 版本与来源追踪（`version`、`last_verified_at`、`owner`）。
- 人工复核接口（pending / approved / rejected 状态机）。

**统一知识条目 Schema（建议）**：

```yaml
id: KR-SEC-000123
source: expert_doc|historical_fragment|postmortem
scope:
  language: [cpp, java, go]
  framework: [spring, grpc]
severity: critical|high|medium|low
strength: must|should|may
confidence: 0.0-1.0
evidence_required:
  - code_path
  - sink_or_source
  - trigger_condition
false_positive_conditions:
  - sanitization_present
  - unreachable_path
version: v1.3.0
last_verified_at: 2026-06-29
owner: security-platform
```

**退出标准**：

- 入库前必须通过 `去重 -> 冲突检测 -> 置信度 -> 人工复核 -> 版本登记`。
- 冲突条目能被拦截并产出冲突报告。
- 旧版本输出仍可被当前 reader 解析（向后兼容测试通过）。

**不做**：在线 Agent 调度、自动修复。

---

## 阶段 3：在线 Multi-Agent 运行时（后续阶段）

> 把知识库接进扫描系统，按“规则 -> 判例 -> RAG”顺序调用，产出可复核的漏洞报告。

**范围**：

- `ScannerAgent`：扫描代码仓库，产出候选风险点（位置、调用链、上下文）。
- `TriageAgent`：基于规则命中 + 判例相似度 + 证据完整度做优先级排序。
- `VerifierAgent`：要求可复核证据（规则条目、判例 ID、代码片段）；证据不足降级为待人工确认。
- `ReportAgent`：输出漏洞报告、误报原因、去重结果、修复建议与引用来源。
- 运行时默认调用顺序：**先规则过滤 -> 再判例匹配 -> 最后 RAG 补充解释**。

```
repoScan -> ScannerAgent -> 规则过滤(D2) -> 判例匹配(D3) -> RAG解释(D1)
        -> TriageAgent -> VerifierAgent -> ReportAgent
```

**退出标准**：

- 三类知识库边界清晰：`D1` 只做语义召回、`D2` 输出 must/should/may 结论、`D3` 输出判例证据与排除条件。
- 端到端能从代码仓库产出带证据引用的漏洞报告。
- 证据不足的发现能自动降级为“待人工确认”。

**不做**：并行优化、自动评测闭环。

---

## 阶段 4：Harness 评测与反馈闭环（后续阶段）

> 用固定评测集做离线回归，把误报/漏报样本回流到离线知识库，形成闭环。

**范围**：

- 评测集：已知漏洞样本 + 误报样本。
- 指标看板：
  - 规则库：命中准确率、误报率、冲突率、过期率。
  - 判例库：相似案例命中率、去重率、误报排除成功率。
  - 向量库：召回覆盖率、引用有效率、解释可用性。
  - 端到端：真实漏洞检出率、平均定位时间、人工复核工作量。
- 反馈回流：误报/漏报/修复样本 -> 离线知识更新 -> 质量控制层复审 -> 运行时再发布。

```
扫描结果 -> Harness评测 -> 指标看板 -> 误报/漏报/修复样本回流
        -> 离线知识更新 -> 质量控制层复审 -> 运行时再发布 -> 扫描结果
```

**退出标准**：

- 固定评测集可一键跑回归并产出指标报告。
- 误报样本能驱动规则/判例的排除条件更新，且不引入回归。
- 同一评测集二次运行结果稳定（可复现）。

**不做**：自动规则生成、跨仓库大规模分布式调度。

---

## 阶段 5：大规模与生产化（后续阶段）

**范围**：

- 入口扩展层：Git / Jira / Confluence / Wiki Dump / 对象存储 connector，输出仍保持统一 `contracts.py`。
- 计算层：把 `run_offline_pipeline` 拆成可并行 stage（A1/B、A2/C、D 写入），用任务队列/批处理调度（Airflow / Ray / Spark）。
- 存储层替换：`D1` -> 向量数据库（Milvus/pgvector/ES）、`D2` -> 规则表/配置中心、`D3` -> 文档库/检索索引（ES/OpenSearch）。
- 缓存与观测：热 query 缓存、召回质量日志、p95/p99 延迟指标。
- 分片构建：按 `doc_id` 分桶并行向量化；迁移到远程 Qdrant 集群（脚本已支持 `--url --api-key`）。

**退出标准**：

- 百万级向量可单机高配承载；千万级可分片/多节点。
- 入口 connector 可替换且不破坏契约。
- 离线构建可并行化，整体吞吐随节点数近线性扩展。

---

## 推荐落地顺序

1. **先质量控制，再开放规则自动入库**（阶段 2 必须早于大规模自动入库）。
2. **先“规则 -> 判例 -> RAG”顺序调用，再并行优化**（阶段 3 先串行跑通）。
3. **先最小评测集，再扩大覆盖**（阶段 4 先用小集合建指标基线）。

## 当前状态

- 阶段 0–1 已完成，全量测试通过。
- 双入口（A1/A2）已可独立运行并可合并运行。
- 质量控制层、Multi-Agent 运行时、Harness 评测闭环均未启动，归属于阶段 2–4。
