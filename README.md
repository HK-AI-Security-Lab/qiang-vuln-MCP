# `rgraph` — 面向代码逻辑漏洞审计的领域推理图谱模块

`rgraph` 是一个**独立、零外部服务依赖**的业务不变量与领域推理图谱引擎（仅依赖 Python 标准库 `sqlite3` 与 `PyYAML`）。它从源码中自动归纳项目特有的业务规则与跨目录权限契约，在审计 Agent 执行前毫秒级注入因果知识切片，不耦合任何特定审计框架（通过一条 CLI 命令或 3 行 Python 即可接入任意 Agent）。

---

## 一、解决什么问题

大模型和传统扫描器擅长发现内存越界、命令注入等通用漏洞，但在挖掘**业务逻辑漏洞**时效果普遍不佳：

- **缺乏业务判定标准（导致漏报）**：业务逻辑漏洞语法正确、无危险函数，仅在某条低权限可达路径上漏掉了业务约束（如“报销审批人不得等于申请人”、或跨进程接口未校验对象 ID 归属）。
- **缺乏跨目录视野（导致误报与轮次耗尽）**：入口鉴权、业务处理与底层兜底常分散在不同目录，Agent 仅看局部文件，要么盲目翻找耗尽轮次，要么把已被异目录门禁拦截的安全函数误报为漏洞。

`rgraph` 在代码审计前为 Agent 按需切出当前模块专属的**业务不变量与跨层防御因果子图**，同时解决逻辑漏洞漏报与跨文件误报问题。

---

## 二、核心原理（Reasoning DAG）

核心数据结构是一张**有向无环的逻辑推理图（Reasoning DAG）**：

- **节点（Node）—— 带源码行号锚点的结构化命题**：
  - **`F-*` 事实节点（Fact）**：记录源码或平台客观事实，覆盖四类源码事实：**入口攻击面与平台架构契约**、**业务状态/数据域与生命周期事实**、已落实的**良性安全守卫（`benign_guard`，阻断误报）**、以及横向对比发现的**待证缺口（`unverified`）**。
  - **`J-*` 推论节点（Judgment）**：由上游事实推导出的**归纳型业务不变量**或**演绎型风险结论**（另支持 `Q-*` 待查疑问、`D-*` 人工裁决辅助节点）。
- **边（Edge / `deps`）——「前提 $\rightarrow$ 结论」逻辑依赖**：
  1. **上下文前提打包**：命中某条推论时，顺着 `deps` 逆向把它的全部上游前提一并召回，避免像传统向量检索（RAG）那样断章取义；
  2. **代码变更失效传递**：上游事实关联的源码发生变动（`stale`）时，沿边自动标记下游推论待复核。
- **多层跨仓继承（`L0 → L1 → L2`）**：
  拆分为 **`L0` 通用安全公理层**（跨语言复用） $\rightarrow$ **`L1` 平台框架层**（同生态跨仓复用，如 OpenHarmony `TF_ASYNC` 异步调用下 `CallingPid == 0`） $\rightarrow$ **`L2` 仓库业务专属层**（单仓隔离维护）。编译期按 `extends` 静态合并校验为单文件 `rgraph.sqlite3`。

---

## 三、标准工作流：建图、用图、维护图

### 1. 自动建图
静态探针扫描入口并按业务模块划分子域（也可挂载 `probes/*.probe.yaml` 声明代码外的业务红线） $\rightarrow$ LLM 横向对比同子域兄弟函数，抽取 `F-*` 守卫/缺口并推导 `J-*` 业务不变量连边 $\rightarrow$ 硬核验磁盘文件路径与行号真实性、校验全局 DAG 无环后编译为 `rgraph.sqlite3`。

> **对应命令**：`rgraph init --mine`、`rgraph build-db`

### 2. 分阶段用图
不在审计中途让 Agent 调工具盲搜，而是在流水线阶段启动前 `<5ms` 确定性导出子图注入首轮 Prompt：提取待审文件符号查 SQLite 倒排表与 `FTS5` 索引 $\rightarrow$ 按阶段偏置打分（`hunt` 挖洞置顶业务不变量与待证缺口，`validate` 验真置顶良性安全守卫） $\rightarrow$ 在字符预算（如 `12,000` 字符）内贪心打包高分节点及其全部上游前提闭包。

> **对应命令**：`rgraph slice --stage <hunt|validate> --file ...`

### 3. 持续维护图
- **源码漂移检测**：比对事实节点绑定的代码片段 `SHA-256` 指纹，代码改版后自动定位行号平移或标记失效（`stale`）节点及下游推论。
- **审计回流与可视化签批**：可选导入外部审计结果（通用 JSON / `SARIF` / `TheHive`）提炼候选补丁，通过在线可视化工作台免 YAML 人工一键签批合入。

> **对应命令**：`rgraph check-drift`、`rgraph distill`、`rgraph serve`

---

## 四、3 行 Python 代码接入任意自研 Agent（零框架耦合）

你不需要使用任何特定审计框架，在自己的脚本里直接调用 `open_graph_store` 即可拿到拼入 Prompt 的 Markdown 知识文本：

```python
from rgraph import open_graph_store

store = open_graph_store("graphs/ohos_graphic2d/rgraph.sqlite3")
res = store.retrieve_ranked_slice(
    "target",
    stage="hunt",                                         # 可选: "hunt"(挖洞) | "validate"(验真去误报) | "trace"(追链路)
    file_paths=["rs_client_to_service_connection_stub.cpp"],
    query="检查 SET_DUAL_SCREEN_STATE 分支是否校验调用方权限", # 当前任务描述或关注的函数/行号
    max_nodes=15,
    max_chars=6000,
)
print(res["markdown"])  # 直接将这段带完整因果前提的 Markdown 拼入你的 Agent Prompt 即可
```

---

## 五、标准工程目录结构

```text
rgraph-project/
├── README.md                         # 项目原理、工作流与快速上手指南
├── pyproject.toml                    # 独立打包配置（pip install -e . 即装即用，仅依赖 PyYAML）
├── .env.example                      # LLM 自动归纳接口环境变量配置模板
├── rgraph/                           # 核心 Python 引擎包
│   ├── store.py / sqlite_store.py    # L0->L1->L2 三层继承加载器与单文件 SQLite 存储引擎
│   ├── retrieval.py                  # 四路锚点召回、分阶段偏置打分与贪心祖先闭包切片器
│   ├── scaffold.py / miner.py        # 新仓一键开荒脚手架 (rgraph init) 与 LLM 业务不变量自动提炼器
│   ├── drift.py                      # 目标代码改版后的 SHA-256 锚点漂移检测与失效传递
│   ├── workbench.py / review.py      # 免 YAML 可视化推理白板服务与人工一键签批写回
│   ├── distill.py / events.py        # 审计反馈蒸馏器与通用事件 / SARIF v2.1.0 导入适配器
│   ├── scanner/                      # 多语言静态探针插件（C++ / Java / Go / 通用目录 + YAML 规则探针）
│   └── _bundled/                     # 内置 L0/L1 通用底座、DAG 形式化校验脚本与看板前端模板
├── graphs/                           # 分层领域知识图谱样例
│   ├── common/                       # 跨仓库复用的 L0 通用安全公理与 L1 OpenHarmony SA 平台底座
│   ├── ohos_bluetooth/               # 样例 1：C++ 蓝牙服务分层演进图谱与可视化白板
│   ├── ohos_graphic2d/               # 样例 2：C++ 2D 渲染引擎跨仓复用图谱与可视化白板
│   └── ohos_request_automined/       # 样例 3：Rust 后台传输服务零人工自动提炼图谱与白板
├── probes/                           # 自定义外部业务红线 YAML 探针样例（如报销防自申自批规则）
├── docs/                             # 核心架构与 8 仓库跨语言实验总报告（设计文档.md）
├── examples/                         # 代表性轨迹分叉与多仓跨语言 A/B 对照实验详细报告
└── tests/                            # 独立自动化单元测试套件（pytest 全链路校验）
```

---

## 六、命令行速查

### 1. 安装与自动建图

```bash
pip install -e .
rgraph init --repo /path/to/repo --out-dir graphs/my_repo --mine
```

### 2. 导出阶段知识切片

```bash
rgraph slice --db graphs/my_repo/rgraph.sqlite3 --stage hunt --file src/service.cpp --query "目标函数权限校验"
```

### 3. 启动可视化工作台

```bash
rgraph serve --yaml graphs/my_repo/rg-repo.yaml --db graphs/my_repo/rgraph.sqlite3 --port 8765
```

### 4. 代码漂移检测与审计回流

```bash
rgraph check-drift --yaml graphs/my_repo/rg-repo.yaml --repo /path/to/repo --db graphs/my_repo/rgraph.sqlite3
rgraph distill --run-json audit_events.jsonl --yaml graphs/my_repo/rg-repo.yaml --db graphs/my_repo/rgraph.sqlite3 --out graphs/my_repo/patch.yaml
rgraph gc --db graphs/my_repo/rgraph.sqlite3 --repo /path/to/repo
```

详细表结构设计、校验规则与 8 仓库对照实验报告请参阅 [docs/设计文档.md](docs/设计文档.md)。
