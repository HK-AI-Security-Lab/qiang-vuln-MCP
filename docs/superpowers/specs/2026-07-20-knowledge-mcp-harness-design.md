# Knowledge MCP 与漏洞挖掘 Harness 设计

日期：2026-07-20  
状态：已批准，待按 TDD 实施

## 目标

- 将公开 Wiki 中可追溯、可执行的安全知识治理为版本化知识卡。
- 将 OpenAnt 的 C/C++ 静态分析产物归一化为稳定的 CodeGraph。
- 通过本地 Knowledge MCP 向固定三 Agent Harness 提供统一、受控的知识与代码查询。
- 在 OpenHarmony UserIAM 上运行 C0–C4 消融实验，以可复现 trace 评估知识和路由策略的增益。

## 范围

首版实施以下离线、可复现能力：

- 对公开静态 Wiki 进行受控采集，保留原始快照与结构块，经 LLM 生成候选知识卡并由确定性质量门发布至 `CanonicalStore`。
- 以只读适配层接入 OpenAnt 的 C/C++ 静态分析，产出版本化 CodeGraph、调用关系与可达性结果。
- 提供本地 stdio Knowledge MCP，以及带 checkpoint、trace 和预算控制的固定三 Agent Harness。
- 在 OpenHarmony UserIAM 上执行 C0–C4 实验；仅消费固定源码与知识快照，不执行动态构建、fuzz 或复现。

## 非目标

首版不实现 Patch Agent，不引入 Redis 或 Kubernetes，不执行 OSS-Fuzz 的 build、fuzz、reproduce 等动态流程。首版也不提供生产级分布式调度、私有站点采集、模型训练或远程 HTTP transport；MCP 使用本地 stdio。

## 四层架构

### 1. 知识采集与治理层

`WikiCrawler` 对公开 Wiki 进行受控采集：限制同域名和允许路径，默认深度 2，并设置页面数、响应大小、超时与重试上限；执行 URL 规范化和 robots 策略，以内容 hash 支持增量更新。

页面先被确定性解析为带标题层级、段落、代码块、表格和精确 source span 的 `SourceSnapshot` 与 `StructuralBlock`。可替换 LLM backend 只负责生成候选知识卡；`QualityGate` 再确定性校验 schema、来源锚点、可执行性、重复、冲突和时效性。无有效来源的候选直接拒绝，冲突或存疑内容进入 quarantine，原始快照始终保留。

### 2. 知识服务层

OpenAnt 作为只读静态 Provider，将 C/C++ 函数、调用图、反向调用图、入口点和可达性结果归一化为版本化 `CodeEntity`、`CallEdge` 和 CodeGraph snapshot。适配层隔离 OpenAnt 的内部文件布局。

Knowledge MCP 聚合 accepted 知识卡与 CodeGraph，对 Harness 暴露稳定工具契约。默认查询不返回 quarantine 内容；所有响应携带 schema 版本、知识或代码 snapshot hash 以及可定位的来源引用。

### 3. 三 Agent 执行层

固定 `TriageAgent -> AnalyzerAgent -> VerifierAgent`：

- Triage 使用入口点、可达性、函数和调用图生成候选队列。
- Analyzer 结合候选代码与 Wiki/专家知识，输出带引用的漏洞假设、适用前提和证据缺口。
- Verifier 沿调用链补证据，输出 `vulnerable | protected | inconclusive`；证据不足必须为 `inconclusive`。

Agent 只能经 MCP 读取知识与代码，不能读取 ground truth。每步使用版本化消息并追加到 `ProcessTrace`，同时记录 checkpoint、固定配置和资源消耗。

### 4. UserIAM 评估层

固定五个条件：

- C0：仅可从 agent-visible bundle 调用受路径根限制的 `read_source_file`；无索引、代码图或知识。
- C1：在 C0 基础上增加 `read_function`、`get_call_graph` 等代码图查询。
- C2：在 C0 基础上增加 `search_knowledge`、`get_knowledge_card` 等 Wiki/专家知识查询。
- C3：仅通过 `retrieve_for_state(routing_mode=ungated)` 获得简单双源 Top-k；不得应用 `applicability` / `invalid_when`。
- C4：仅通过 `retrieve_for_state(routing_mode=gated)` 由 Router 应用 `applicability` / `invalid_when` 策略。

模型、Prompt、Harness、源码 snapshot、Wiki snapshot、工具预算和重复次数在各条件间固定。ground truth 与 agent-visible 数据物理隔离，评估器只在运行结束后读取 ground truth。

## 核心 Contracts

所有持久化对象和 MCP 消息都包含 `schema_version`。破坏性变更提升主版本；读取端拒绝未知主版本。每次运行固定并记录输入、配置和产物 hash。

- `SourceSnapshot`：规范化 URL、抓取时间、父子链接、HTTP 元数据、内容 hash、原始内容位置和采集错误。
- `StructuralBlock`：稳定 block id、snapshot hash、块类型、标题路径、正文和精确 source span。
- `CandidateKnowledgeCard`：LLM 原始候选及模型、Prompt hash；它是不可信中间产物，不能直接供 Agent 使用。
- `CanonicalKnowledgeCard`：`statement`、`knowledge_type`、`applicability`、`invalid_when`、`evidence_required`、`recommended_actions`、`source_refs`、`confidence`、质量状态及版本。
- `CodeEntity` / `CallEdge`：稳定实体 id、语言、仓库和 commit、源码位置、符号签名、边类型及 Provider provenance。
- `MCPResponse`：request id、schema version、snapshot hash、结果数据或结构化错误；成功与错误互斥。
- `AgentState`：run id、当前 phase、候选队列、假设、证据缺口、预算、固定配置 hash 和 checkpoint 序号。
- `ProcessTrace`：有序事件、Agent 输入输出、工具请求摘要、retrieved/exposed/adopted 知识、evidence、claim、verdict、token、延迟和错误。
- `ExperimentRun`：condition id、task id、重复序号、所有固定 snapshot/config hash、最终 verdict、指标和 trace 引用。

任何 Agent 可见对象不得包含标签、gold 关键词或 ground-truth 引用。

## MCP Tools

管理工具：

- `ingest_wiki`：提交受控采集与治理任务，返回 job id 和目标 snapshot。
- `index_repository`：索引固定仓库 commit，返回 job id 和 CodeGraph snapshot。
- `get_ingestion_status`：查询任务状态、统计和结构化错误。
- `get_manifest`：按 snapshot 读取 schema、输入、hash、模型/Prompt、产物统计与错误清单。

查询工具：

- `read_source_file`：按相对路径和源码 snapshot 读取 agent-visible bundle 内的文件；解析后的路径必须位于配置的 bundle 根内，越界、绝对路径或未授权 snapshot 一律拒绝。
- `search_knowledge`：按查询、过滤条件和 Top-k 返回 accepted 卡片摘要及匹配原因。
- `get_knowledge_card`：按稳定 id 返回完整卡片和 source refs。
- `read_function`：按 CodeEntity id 返回函数源码、位置和 snapshot。
- `get_call_graph`：返回受深度与节点预算限制的正向或反向调用图。
- `retrieve_for_state`：接收 `AgentState` 与 `routing_mode=ungated|gated`，返回少量 Top-k 代码与知识、匹配原因、适用/失效条件和引用。`ungated` 不执行知识门控，`gated` 必须由 Router 应用适用/失效策略；条件配置强制 C3 使用前者、C4 使用后者。

为兼容现有能力，可在适配层保留 `query_rules`、`query_cases`、`query_rag` 和 `broker_match`，新 Agent 默认只调用 `retrieve_for_state`。

`ingest_wiki`、`index_repository`、`get_ingestion_status` 和 `get_manifest` 仅绑定可信 controller capability。Agent 运行 client 仅拥有上述查询工具的只读白名单，调用管理工具必须返回 `policy denied`；ground truth 永不属于任何 capability、bundle、snapshot 或 MCP 响应。

条件级 Agent 工具白名单由 MCP 服务器按 `run_id + condition_id` 强制，不得依赖 Prompt 约定；除非下列明确列出，工具调用一律返回 `policy denied`。每个条件还可读取非知识类 run metadata：

- C0：`read_source_file`。
- C1：`read_source_file`、`read_function`、`get_call_graph`。
- C2：`read_source_file`、`search_knowledge`、`get_knowledge_card`。
- C3：`read_source_file`、`retrieve_for_state(routing_mode=ungated)`。
- C4：`read_source_file`、`retrieve_for_state(routing_mode=gated)`。

因此 C3/C4 均不得调用 `search_knowledge`、`get_knowledge_card`、`query_*` 或 `broker_match` 绕过检索策略；`retrieve_for_state` 的模式与当前条件不一致同样拒绝。

## 状态机与恢复

唯一正常路径为：

`INIT -> INDEX -> TRIAGE -> ANALYZE -> VERIFY -> REPORT`

- INIT 固定配置、预算和 snapshot；INDEX 完成或验证索引。
- 每次成功转换前校验输入消息版本，转换后原子写入 checkpoint 与 trace。
- 恢复时从最后一个完整 checkpoint 重放；同一 run id 和 step id 的重复请求必须幂等。
- run status 与 phase 分离，可为 `pending | running | succeeded | failed`；失败不伪造新的业务 phase。
- 工具预算、token 或时间预算耗尽时停止继续取证，Verifier 输出 `inconclusive`，REPORT 保留预算错误。

## 错误处理

- 输入、schema 或 snapshot 不匹配时 fail closed，不猜测转换，也不混用不同 snapshot。
- 网络超时、限流和瞬时 5xx 仅在采集边界进行有上限的退避重试；解析、质量门和 Agent 逻辑不盲目重试。
- LLM 非法输出保留原文与错误，候选进入 rejected/quarantine，不能进入 accepted store。
- 单页采集失败写入 manifest 并允许任务按策略部分完成；无法满足最小完整性时整个 snapshot 不发布。
- MCP 使用稳定错误码区分 invalid input、policy denied、not found、snapshot mismatch、budget exceeded、provider failure 和 internal error；响应不泄露堆栈或本地敏感路径。
- OpenAnt Provider 的解析或元数据读取错误必须原样作为 `provider failure` 传播：当前 CodeGraph snapshot 不发布，禁止静默选用旧 scan 或任何回退结果；Harness 记录错误并给出 `inconclusive`。本项目不修改 OpenAnt 内部扫描生命周期。
- trace 和 manifest 禁止写入密钥、完整 Prompt 私密配置或 ground truth。

## 测试策略

实现顺序遵循 RED-GREEN-REFACTOR。单元测试全部离线，使用 fake HTTP、fake LLM 和 fake MCP client：

- 采集：域名/路径/深度/大小边界、robots、重试、URL 规范化、内容 hash 与增量更新。
- 治理：HTML 结构和 source span、非法 LLM 输出、来源锚定、去重、冲突、过期与 quarantine。
- CodeGraph：C/C++ fixture、OpenAnt schema 兼容、正反向调用图、入口点、可达性归一化及 parse/元数据错误的 `provider failure` 传播。
- MCP：每个工具的 schema、snapshot 隔离、accepted 默认可见性、错误码、预算限制，以及 Agent client 按 `run_id + condition_id` 拒绝管理工具和条件外工具。
- Harness：合法/非法状态转换、幂等恢复、C0–C4 权限矩阵、C3 `ungated`/C4 `gated` 隔离与绕过尝试、预算耗尽、引用传播和三类 verdict。
- 实验：C0–C4 可见数据隔离、固定配置、trace 完整性、指标计算及 UserIAM 本地 E2E。

新增生产代码的分支覆盖率目标不低于 85%。交付门禁为全量 pytest、MCP 集成测试和 UserIAM 本地 E2E 全部通过；真实 LLM 仅用于固定配置 benchmark，不替代确定性测试。

## 预注册指标与阈值

可评估任务固定为 UserIAM `ground_truth` 中同时包含 `verdict` 和 `expected_code_evidence` 的全部 10 个 case。主指标为“判断正确且证据完整率”：最终 verdict 必须正确，且 Agent trace 的证据文本须对每项 `expected_code_evidence` 至少给出一条匹配的归一化引用；`inconclusive` 视为 verdict 不正确。

C4 是唯一相对 C0 的主要比较，首版成功线为至少提升 **15 个百分点**；C3 对 C0 仅作预先声明的次要比较，不用于主成功判定。安全非劣阈值为 negative/fixed 样本误报率：C4 相对 C0 不得恶化超过 **5 个百分点**。

同时报告但不作为首版成功判定的诊断指标包括：关键函数 Top-3 命中率、漏洞判断准确率、证据完整率、知识 Recall@k、知识采用率、工具调用次数、token 和延迟。未达阈值时不改口径，保留完整 trace，并按知识噪声、检索失败或 Agent 未采用分类分析。

## 参考项目复用边界

- `dig` 是主工程；复用现有离线知识编排、知识查询和 Apache trace schema，但新 contract 通过显式适配器接入，不让旧内部表示泄漏到 MCP。
- OpenAnt 仅作为静态解析与 CodeGraph Provider；复用其 parser adapter 和 RepositoryIndex 能力，不依赖内部目录布局，不修改其扫描生命周期。
- Buttercup 仅借鉴类型化消息、事件和状态持久化思想；首版不复用其 Redis/Kubernetes 部署架构。
- oss-crs/libCRS 仅用于预留 `Finding -> bug-candidate` 适配边界；首版不进入 build、fuzz、reproduce，也不执行 OSS-Fuzz。

