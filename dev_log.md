# 开发日志：专家知识落盘与 Agent 漏洞挖掘协同设计

## 1. 当前代码与数据处理现状

当前项目已经完成离线知识构建主干，整体仍以 `workflow.md` 中的 A1/A2 -> B/C -> D 流程为核心：

- A1 历史碎片输入：通过 `src/source/load_fragments.py` 归一化历史问题、commit diff、根因片段。
- A2 专家文档输入：通过 `src/source/load_expert_docs.py` 读取 md/pdf 等专家材料。
- B1/B2/B3 历史碎片处理：通过 `src/fragment/` 抽取线索、聚类泛化、生成危险模式。
- C1/C2/C3/C4/C5 专家文档处理：通过 `src/expert_doc/` 完成语义切片、分类、规则抽取、案例卡生成、向量化。
- D1/D2/D3 知识落盘：通过 `src/store/` 生成 `rag_vectors.jsonl`、`rules.yaml`、`case_cards.jsonl`。
- 管线编排：`src/pipeline/run_offline_pipeline.py` 负责整体流程，`src/pipeline/contracts.py` 定义核心数据契约。

当前三类主要知识产物：

- `rules.yaml`：适合表达静态安全约束，例如必须校验长度、权限、生命周期、认证状态。
- `case_cards.jsonl`：适合表达历史漏洞事实，例如触发条件、根因、修复方式、排除条件。
- `rag_vectors.jsonl`：适合表达背景知识、领域原理、流程说明，用于语义召回。

现有 OpenHarmony 示例数据已经能体现子系统级知识，例如 ArkUI、DSoftBus、graphic_graphic_2d、UserIAM 等，但当前抽取结果仍偏“摘要化”，例如规则里的 `condition` 和案例里的 `trigger_condition` 还比较泛化，距离“可执行审计策略”还有差距。

## 2. 当前主要问题诊断

当前数据处理不应被理解为“LLM 读完整篇文档后直接总结出规则、RAG、判例”。更合理的质量控制链路应该是：

```text
原始文档
-> 语义切片
-> 每个 chunk 抽取候选知识
-> 保留 source_text / chunk_id / doc_id
-> 结构化校验
-> 冲突检测
-> 人工抽样复核
-> 入库
-> Agent 使用后回写效果
```

现有三类落盘的不足：

- `rules.yaml` 适合表达静态约束，不适合表达专家推理过程。
- `case_cards.jsonl` 适合表达历史事实，不适合表达可泛化决策。
- `rag_vectors.jsonl` 适合补背景，不适合做稳定控制流。
- 三者缺少统一的 `observation / action / evidence` 接口。
- 三者缺少“负知识”：什么情况下不查、何时降级、何时停止。
- 三者缺少运行时反馈：Agent 有没有真的用上这些知识，用了以后是否有效。

因此，下一阶段不应只是继续扩大 RAG，而应把专家经验从“可读文本”升级为“可执行搜索导航”。

## 3. 核心设计约定

### 3.1 Rule 与 DecisionPoint 的区别

`Rule` 是安全约束，回答：

```text
在某个 scope 下，代码必须满足什么条件？
违反后风险是什么？
能否被验证？
```

例如：跨 IPC 边界进入敏感操作前必须完成权限校验。

`DecisionPoint` 是审计分叉点，回答：

```text
当 Agent 观察到某些现象时，下一步应该优先查什么、降低什么、需要什么证据？
```

例如：如果图像尺寸来自外部输入，并参与 buffer 分配，优先检查整数溢出和越界写。

### 3.2 PathCondition 必须拆成两类

第一类是 `CodePathCondition`，属于程序分析条件，尽量能被工具验证：

- source 是否可控。
- source 是否到达 sink。
- `auth_check` 是否支配 `sensitive_op`。
- `index < size` 是否恒成立。
- async callback 是否可能在对象释放后触发。

第二类是 `ExpertPathCondition`，属于专家推理条件，用于指导审计策略：

- 如果输入不可控，降低内存破坏可利用性优先级。
- 如果状态机没有跨请求持久状态，降低重放风险。
- 如果权限检查发生在 IPC 边界之前，继续看参数校验。

`ExpertPathCondition` 本身不是代码事实，但应该驱动 Agent 去验证对应的 `CodePathCondition`。

### 3.3 ExclusionRule 默认不能硬剪枝

排除规则是漏洞挖掘中风险最高的知识类型。默认策略：

- `exclude` 默认只能降权，不能完全剪枝。
- 只有满足强证据时才允许 `hard exclude`。
- `hard exclude` 必须记录证据链。
- Agent 最终报告必须说明为什么没有继续查某方向。
- 高危漏洞类型下，`exclude` 自动降级为 `deprioritize`。

允许 hard exclude 的最低条件：

```text
排除条件有明确 CodePathCondition
工具验证通过
当前漏洞类型允许剪枝
```

### 3.4 EvidenceRequirement 要 predicate 化

`EvidenceRequirement` 不应只是自然语言，而应包含“自然语言说明 + 可验证 predicate”。

示例：

```yaml
evidence_id: ev-auth-before-sensitive-op
description: "敏感操作前必须完成认证状态检查"
predicate:
  type: cfg_dominator_check
  check_node: auth_state_verified
  target_node: sensitive_operation
  expected: dominates
tool_hint:
  - cfg
  - call_graph
  - custom_static_analyzer
```

### 3.5 DecisionPoint 必须映射到 ToolAction

“下一步代码分析动作”不能只写自然语言，需要映射到工具动作：

- `AST_PATTERN`
- `CALL_GRAPH_TRAVERSAL`
- `TAINT_QUERY`
- `DATAFLOW_QUERY`
- `CFG_DOMINATOR_CHECK`
- `STATE_MACHINE_EXTRACTION`
- `LIFECYCLE_ANALYSIS`
- `PATCH_DIFF_ANALYSIS`
- `FUZZ_HARNESS_GENERATION`
- `CODEQL_QUERY`
- `SEMGREP_RULE`
- `CUSTOM_STATIC_ANALYZER`

## 4. KnowledgeBroker 设计方向

专家知识不应直接控制 Agent，而应作为 `search prior`。权重不能写死成固定比例，应由证据强度、历史有效性、当前阶段和冲突程度动态调整。

Broker 输入应包括：

- Agent observation。
- 代码片段与文件范围。
- AST pattern。
- call graph 节点。
- taint/dataflow facts。
- CFG/状态机/生命周期分析结果。
- tool trace。
- 当前阶段与预算。

Broker 检索四类知识：

- `RuleStore`：按 subsystem / vuln_type / code facts 匹配硬约束。
- `CaseStore`：按症状、根因、代码特征、embedding 相似度匹配历史案例。
- `DecisionStore`：按 observation + scope + hypothesis 匹配专家分叉策略。
- `RagStore`：只补背景和解释，不单独决定扫描方向。

优先级原则：

```text
已验证代码事实 > hard rule > decision point > case similarity > RAG
```

动态打分可抽象为：

```text
score(action)
= code_evidence_strength
+ knowledge_match_score
+ case_similarity
+ rule_strength
+ historical_success
+ stage_fit
+ exploration_bonus
- conflict_penalty
- evidence_gap_penalty
- tool_cost
```

Broker 返回给 Agent 的内容需要控 token，只返回少量高价值内容：

- top decisions。
- top rules。
- top cases。
- 1 到 3 个短 RAG snippets。
- evidence required。
- recommended tool actions。
- safety notes。

同时必须记录：

```text
knowledge_id -> recommended_action -> actual_tool_call -> new_fact -> useful / not_useful
```

这样才能评估知识是否真的影响了 Agent 行为。

## 5. 隐含决策点抽取方法

隐含决策点不能只靠 LLM 总结，建议使用四种来源。

### 5.1 从文档话语结构中抽

识别这些信号词：

```text
如果、当、除非、否则、优先、通常、先、再、最后、不必、可以排除、降低关注、需要确认、只有在
```

抽取目标：

```text
condition -> hypothesis / action / priority / exclusion
```

### 5.2 从案例中抽审计轨迹

每个 case 不只抽 `trigger / root_cause / fix`，还要抽：

```text
symptom -> hypothesis -> evidence -> action -> conclusion -> excluded_direction
```

### 5.3 从专家 review 中补负知识

需要问专家的问题不是“这个规则对不对”，而是：

- 什么情况下这个判断不成立？
- 看到这个现象时你不会查什么？
- 为什么先看这个文件？
- 什么证据足够让你停止查这个方向？
- 如果这个条件不存在，风险会降到什么程度？

### 5.4 让专家 review decision trace

专家应 review 推理轨迹，而不是只 review 最终 JSON：

```text
观察到 A
系统提出假设 B
系统准备先查 C
系统准备降低 D
理由是 E
需要证据 F
```

这种 review 更容易发现“错误剪枝、缺少条件、优先级错误、证据不足”等问题。

## 6. 下一步行动安排

### 阶段一：定义语义边界

先不要大规模生成新 JSON，先在文档和 schema 中定义清楚：

- `Rule`
- `Case`
- `RagChunk`
- `DecisionPoint`
- `CodePathCondition`
- `ExpertPathCondition`
- `ToolAction`
- `EvidencePredicate`
- `ReasoningTrace`

重点明确每个字段的：

- 语义。
- 是否可被工具验证。
- 运行时作用。
- 是否允许影响剪枝。
- 失败时如何降级。

### 阶段二：新增 DecisionStore

新增产物：

```text
data/output/<run>/kb/decision_points.jsonl
data/output/<run>/kb/reasoning_traces.jsonl
```

先从 OpenHarmony 示例中抽一批小规模 decision points，不追求数量，先追求语义一致。

优先抽取对象：

- ArkUI：JS/Native 边界、异步回调、生命周期。
- DSoftBus：认证、权限、协议状态机、重放。
- graphic_graphic_2d：buffer 偏移、整数溢出、Surface 生命周期。
- UserIAM：challenge 一次性、凭据边界、执行器权限。

### 阶段三：建立 KnowledgeBroker Adapter

先不做完整 Agent runtime，可以先做一个离线 Broker demo：

```text
输入 observation + code facts
-> 召回 rules / cases / decisions / rag
-> 生成 knowledge_bundle
-> 给出 recommended_tool_actions
```

目标是验证三类已有知识加上 decision points 后，是否能形成稳定、可解释的下一步分析动作。

### 阶段四：绑定工具动作

为每条 decision point 绑定至少一个工具动作类型，例如：

- 图形 buffer 风险 -> `AST_PATTERN` + `DATAFLOW_QUERY` + `CFG_DOMINATOR_CHECK`
- DSoftBus 重放风险 -> `STATE_MACHINE_EXTRACTION` + `CFG_DOMINATOR_CHECK`
- ArkUI UAF 风险 -> `LIFECYCLE_ANALYSIS` + `CALL_GRAPH_TRAVERSAL`
- UserIAM challenge 风险 -> `STATE_MACHINE_EXTRACTION` + `DATAFLOW_QUERY`

### 阶段五：加入质量评估

入库质量指标：

- source anchoring rate。
- schema valid rate。
- decision recall。
- negative knowledge recall。
- predicate verifiability。
- conflict rate。
- over-generalization rate。

使用质量指标：

- knowledge hit rate。
- knowledge use rate。
- action success rate。
- time to key evidence。
- false positive reduction。
- false negative risk。
- trace completeness。

最终做 A/B/C 对比：

```text
A 组：Agent 不用专家知识
B 组：Agent 使用 Rule + Case + RAG
C 组：Agent 使用 Rule + Case + RAG + DecisionPoint + ToolAction
```

如果 C 组不能提升定位速度、关键证据命中率或误报控制，说明 decision point 仍只是结构化文本，还没有成为真正的搜索导航。

## 7. 当前结论

下一阶段的重点不是继续扩大 RAG，也不是盲目增加字段，而是先把专家知识的运行时语义定义清楚。

最关键的工程原则：

- `DecisionPoint` 是审计分叉，不是漏洞结论。
- `PathCondition` 必须区分代码路径条件和专家推理路径条件。
- `ExclusionRule` 默认只能降权，不能硬剪枝。
- `EvidenceRequirement` 要尽量 predicate 化。
- `DecisionPoint` 必须映射到具体 `ToolAction`。
- `KnowledgeBroker` 要记录知识是否真正影响 Agent 行为。
- 最终漏洞结论必须回到代码证据，而不是知识库文本。

## 8. 2026-07-13 实现进展

本轮完成了 DecisionPoint 最小闭环：

- 在管线契约中增加 `DecisionPoint`；
- 增加基于专家材料的 DecisionPoint 抽取与落盘；
- 增加 CVE seed、holdout、negative 评估数据；
- 增加 observation 到 DecisionPoint 的离线 Broker；
- 增加基础、对抗和 mutation 鲁棒性评估；
- 增加 `knowledge_bundle -> audit_plan` 的确定性 Agent dry-run；
- 增加 broker 一键检查脚本及对应单元测试；
- README 补充当前链路、实测指标和能力边界。

当前验证结果：

- 全量测试：`105 passed`；
- mutation 正样本命中率：`0.9375`；
- 保护性负样本抑制率：`1.0000`；
- Agent dry-run 计划动作命中率：`1.0000`；
- Agent dry-run 证据命中率：`0.7500`。

边界保持不变：当前 extractor、broker 和 dry-run 都属于离线确定性 MVP，不执行真实漏洞分析工具，也不证明真实 Agent 漏洞发现率或跨项目泛化能力。
