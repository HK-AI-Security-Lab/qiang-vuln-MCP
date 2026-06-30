


%%{init: {
  "theme": "base",
  "themeVariables": {
    "fontFamily": "Microsoft YaHei, Inter, sans-serif",
    "primaryColor": "#ffffff",
    "lineColor": "#6B7280",
    "tertiaryColor": "#F8FAFC"
  }
}}%%

flowchart LR

    %% ========== 样式 ==========
    classDef source fill:#EEF4FF,stroke:#3B82F6,stroke-width:1.5px,color:#111827
    classDef fragment fill:#FFF7ED,stroke:#F59E0B,stroke-width:1.5px,color:#111827
    classDef document fill:#ECFDF5,stroke:#10B981,stroke-width:1.5px,color:#111827
    classDef kb fill:#FDF2F8,stroke:#DB2777,stroke-width:1.8px,color:#111827
    classDef note fill:#F8FAFC,stroke:#94A3B8,stroke-dasharray:5 5,color:#334155

    %% =========================================================
    %% 离线数据处理管线
    %% =========================================================
    subgraph OFFLINE["离线数据处理管线 · 构建可调用知识库"]
        direction LR

        %% ========== 输入源 ==========
        subgraph SRC["① 原始知识输入"]
            direction TB

            A1["历史碎片<br/><br/>输入：commit diff / 问题单 / 零散根因分析<br/>用途：提供历史漏洞线索"]
            A2["专家文档<br/><br/>输入：设计约束 / 安全架构 / 根因报告<br/>用途：提供高质量领域知识"]
        end

        %% ========== 历史碎片处理 ==========
        subgraph FRAG["② 历史碎片处理管线"]
            direction TB

            B1["线索提取器<br/><br/>输入：历史碎片<br/>处理：LLM 抽取漏洞关键信息<br/>输出：漏洞线索卡"]

            B2["模式聚类泛化器<br/><br/>输入：漏洞线索卡<br/>处理：相似线索聚类，抽象共性原因<br/>输出：通用漏洞模式"]

            B3["模式库生成器<br/><br/>输入：通用漏洞模式<br/>处理：整理成可复用审计模式<br/>输出：代码危险模式条目"]
        end

        %% ========== 专家文档处理 ==========
        subgraph DOC["③ 专家文档处理管线"]
            direction TB

            C1["语义切片引擎<br/><br/>输入：专家文档<br/>处理：按标题 / 代码块 / 列表边界切片<br/>输出：语义完整知识块"]

            C2["知识块分类器<br/><br/>输入：语义知识块<br/>处理：识别知识类型<br/>输出：硬约束 / 设计原理 / 漏洞案例 / 流程说明"]

            C3["结构化规则抽取器<br/><br/>输入：硬约束类知识块<br/>处理：抽取约束条件、适用范围、违反后果<br/>输出：YAML / JSON 规则"]

            C4["案例卡片化器<br/><br/>输入：漏洞案例类知识块<br/>处理：提取触发条件、根因、修复方式、排除条件<br/>输出：漏洞判例卡"]

            C5["向量嵌入器<br/><br/>输入：设计原理 / 流程说明类知识块<br/>处理：embedding + metadata 归档<br/>输出：可语义检索的向量数据"]
        end

        %% ========== 可调用知识库 ==========
        subgraph KB["④ 可调用知识库"]
            direction TB

            D1[("RAG 向量库<br/><br/>输入：向量数据 / 危险模式描述<br/>输出：语义召回结果<br/>用途：补充背景知识、设计原理、流程说明")]

            D2[("结构化规则库<br/><br/>输入：YAML / JSON 规则 / 危险模式规则<br/>输出：硬约束 / 软指导<br/>用途：约束校验、规则匹配")]

            D3[("漏洞判例库<br/><br/>输入：漏洞判例卡 / 模式判例<br/>输出：相似案例、特征签名、误报排除条件<br/>用途：判例匹配、去重、误报排除")]
        end

        %% ========== 主数据流 ==========
        A1 --> B1 --> B2 --> B3

        A2 --> C1 --> C2
        C2 -->|"硬约束"| C3
        C2 -->|"漏洞案例"| C4
        C2 -->|"设计原理 / 流程说明"| C5

        %% ========== 入库 ==========
        B3 -->|"危险模式描述"| D1
        B3 -->|"危险模式规则"| D2
        B3 -->|"模式判例"| D3

        C3 -->|"结构化规则"| D2
        C4 -->|"漏洞判例卡"| D3
        C5 -->|"向量数据"| D1
    end

    %% ========== 外部调用说明 ==========
    CALL["供 Multi-Agent 漏洞挖掘系统按需调用<br/>不直接整体塞进 prompt"]

    D1 -.->|"语义召回"| CALL
    D2 -.->|"规则校验"| CALL
    D3 -.->|"判例匹配 / 去重 / 误报排除"| CALL

    %% ========== 节点样式 ==========
    class A1,A2 source
    class B1,B2,B3 fragment
    class C1,C2,C3,C4,C5 document
    class D1,D2,D3 kb
    class CALL note

    %% ========== 分组样式 ==========
    style OFFLINE fill:#FAFAFA,stroke:#94A3B8,stroke-width:1.5px
    style SRC fill:#F8FAFF,stroke:#3B82F6,stroke-width:1px
    style FRAG fill:#FFFBEB,stroke:#F59E0B,stroke-width:1px
    style DOC fill:#F0FDF4,stroke:#10B981,stroke-width:1px
    style KB fill:#FDF2F8,stroke:#DB2777,stroke-width:1px

## 架构评审补充（Multi-Agent + Harness）

### 1) 保留离线知识构建主干，并明确三类知识库边界

- `RAG 向量库`：只负责语义召回背景知识、设计原理、流程说明，不直接输出高风险判定结论。
- `结构化规则库`：只负责硬约束/软指导的规则匹配与约束校验，输出 `must / should / may` 级别结论。
- `漏洞判例库`：只负责相似案例匹配、误报排除、重复发现去重，输出判例证据和排除条件。
- 运行时默认调用顺序：先规则过滤，再判例匹配，最后 RAG 补充解释。

### 2) 入库前新增质量控制层（冲突检测、置信度、版本、人工审核）

```mermaid
flowchart LR
    subgraph offlineBuild[离线构建]
        rawData[历史碎片/专家文档] --> preprocess[提取/切片/分类]
        preprocess --> candidateAssets[候选知识条目]
    end

    subgraph qualityGate[质量控制层]
        dedupCheck[去重与归并]
        conflictCheck[冲突检测]
        confidenceScore[置信度评分]
        manualReview[人工复核]
        versioning[版本与来源追踪]
    end

    subgraph knowledgeStore[可调用知识库]
        d1[RAG向量库]
        d2[结构化规则库]
        d3[漏洞判例库]
    end

    candidateAssets --> dedupCheck --> conflictCheck --> confidenceScore --> manualReview --> versioning
    versioning --> d1
    versioning --> d2
    versioning --> d3
```

### 3) 在线调用编排（Multi-Agent 运行时）

```mermaid
flowchart LR
    repoScan[代码仓库扫描] --> scannerAgent[ScannerAgent]
    scannerAgent --> ruleStage[规则过滤: 结构化规则库]
    ruleStage --> caseStage[判例匹配: 漏洞判例库]
    caseStage --> ragStage[RAG解释补充: 向量库]
    ragStage --> triageAgent[TriageAgent]
    triageAgent --> verifyAgent[VerifierAgent]
    verifyAgent --> reportAgent[ReportAgent]
```

- `ScannerAgent`：产出候选风险点（代码位置、调用链、上下文）。
- `TriageAgent`：基于规则命中 + 判例相似度 + 证据完整度做优先级排序。
- `VerifierAgent`：要求可复核证据（规则条目、判例 ID、代码片段），证据不足则降级为待人工确认。
- `ReportAgent`：输出漏洞报告、误报原因、去重结果、修复建议和引用来源。

### 4) 统一知识条目 Schema（建议）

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

### 5) Harness 评测与反馈闭环

```mermaid
flowchart LR
    runResult[扫描运行结果] --> harnessEval[Harness评测]
    harnessEval --> metricBoard[指标看板]
    metricBoard --> feedbackIngest[误报/漏报/修复样本回流]
    feedbackIngest --> offlineRefresh[离线知识更新]
    offlineRefresh --> qualityGateLoop[质量控制层复审]
    qualityGateLoop --> runtimeUse[运行时再发布]
    runtimeUse --> runResult
```

- 规则库指标：规则命中准确率、误报率、冲突率、过期率。
- 判例库指标：相似案例命中率、去重率、误报排除成功率。
- 向量库指标：召回覆盖率、引用有效率、解释可用性。
- 端到端指标：真实漏洞检出率、平均定位时间、人工复核工作量。

### 6) 推荐落地顺序

1. 先把质量控制层补齐，再开放规则自动入库。
2. 先实现“规则 -> 判例 -> RAG”顺序调用，再做并行优化。
3. 先接入最小评测集（已知漏洞样本 + 误报样本），再扩大覆盖范围。