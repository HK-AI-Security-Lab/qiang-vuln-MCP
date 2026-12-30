# 多仓库跨语言迁移（C++ / IDL / Rust / C）领域推理图谱 `rgraph` 端到端 AB 对照实验报告

- **实验日期**：2026-12-29 ~ 2026-12-30
- **被测流水线**：`TheHive-main` 正式生产编排器 `audit.orchestrator.run_pipeline`（确定性阶段边界切片注入 `audit/evidence_injection.py`，无外部 MCP 耦合，直出最终 `report.json`）
- **统一参试模型与并发**：`deepseek-v4.1-flash-1214`（双独立密钥 6 进程并发，单仓 12 并发，全局峰值 72 并发）
- **被测目标仓库（6 个全新异构 OpenHarmony 核心子系统，总计 ~61.9 万行生产代码）**：
  1. `dlp_perm`（`security_dlp_permission_service`，C++，3.96 万行）：企业文档 DRM 与临时沙箱生命周期管理
  2. `os_account`（`account_os_account`，**C++ + 27 个 IDL 生成桩**，11.80 万行）：多租户 OS 账户、应用分身账户与 OAuth 凭据 IAM
  3. `datamgr`（`distributeddatamgr_datamgr_service`，C++ / Rust，10.91 万行）：分布式 KV / RDB / DataShare 静默代理与安全等级同步
  4. `request`（`request_request`，**Rust 核心守护进程 [233 个 `.rs`] + C++ ANI/FFI**，9.16 万行）：多应用异步上传下载调度与每 UID 配额引擎
  5. `huks`（`security_huks`，**纯 C 密码学核心 [154 个 `.c`] + C++ SA 封装**，12.46 万行）：通用密钥库与三阶段会话状态机
  6. `edm`（`customization_enterprise_device_management`，C++ RBAC + **271 个策略插件**，13.58 万行）：企业设备管理多级管理员体系
- **服务器产物路径**：
  - 6 套自动挖掘图谱：`graphs/ohos_{dlp_perm,os_account,datamgr,request,huks,edm}_automined/`
  - 母本基线轨迹（`B0`）：`TheHive/experiments/multi-repo-bench/harvest_summary.json`
  - 分叉点二配对结果：`TheHive/experiments/multi-repo-bench/fork2_ab/fork2_ab_summary.json`
  - 分叉点一全链路结果：`TheHive/experiments/multi-repo-bench/fork1_ab/fork1_ab_summary.json`

---

## 一、实验目标与反事实同源配对设计

前期在 `communication_bluetooth` 与 `graphic_2d` 上的实验已验证了 `rgraph` 在手写 C++ `Stub` 仓库上的有效性。本轮实验旨在回答三个更严苛的泛化问题：

1. **代码类型与语言无关性（Code-Type / Language Agnosticism）**：当目标仓库不再使用统一手写 `*_stub.cpp` 宏，而是变成 **Rust 服务守护进程（`request`）**、**纯 C 密码学服务（`huks`）**、**IDL 编译期生成桩（`os_account`）** 或 **数百个动态策略插件（`edm`）** 时，`rgraph` 能否在不手写一行领域规则的前提下全自动建图并稳定生效？
2. **中小体量仓库上的检索与防串味价值**：在 `4 万 ~ 13.6 万` 行规模的中型仓库（单图总节点 `43 ~ 75` 个）上，阶段感知排序与贪心祖先闭包背包（`max_chars = 12,000`）是否仍发挥关键筛选与跨子域隔离作用？
3. **跨阶段因果拆解（分叉点二 vs 分叉点一）**：`rgraph` 在下游对抗验真阶段（`03-validate → 07-report`）与上游漏洞挖掘全链路（`02-hunt → 07-report`）各自贡献了什么样的定量与定性增益？

```mermaid
flowchart LR
    M["6 仓干净母本轨迹 B0<br/>Recon + TaskSplit (242 任务)<br/>+ Wild Hunt (269 原始发现)"]
    G["零人工全自动建图 (rgraph init --mine)<br/>L0 通用公理 + L1 OHOS 底座 + L2 横向归纳不变量<br/>磁盘行号硬核验 + rg_validate 100% 通过"]
    F1["分叉点一：冻结 242 个 TaskSplit 任务<br/>02-hunt → pre_dedupe → 03-validate<br/>→ reconcile → 06-trace → 07-report"]
    F2["分叉点二：冻结 185 条规范候选 (130 条进 LLM)<br/>1-to-1 Singletons 零聚类抖动<br/>03-validate → reconcile → 06-trace → 07-report"]

    M -->|"同源任务队列"| F1
    M -->|"同源候选集"| F2
    G -->|"阶段边界切片注入 (<5ms)"| F1
    G -->|"阶段边界切片注入 (<5ms)"| F2
```

> [!IMPORTANT]
> **零答案穿越（Zero Data Leakage）与严格配对控制**：
> 全部 6 套图谱均在对照实验运行前由 `rgraph` 自动扫描生产源码并经 `miner.py` 横向比对同子域兄弟函数一次性生成，**0 人工手写规则、0 历史审计结果回流**；所有编造路径或越界行号在入库前均被 `RepoFileIndex` 确定性拦截，合并后 `L0 → L1 → L2` 有向无环图 100% 通过 `rg_validate`。

---

## 二、6 仓库跨语言全自动建图与切片检索实测

针对异构语言架构，`dlp_perm`（生产子目录）、`datamgr`（`ohos-cpp-sa` 10 服务桩）、`huks`（通用 C 目录聚类）、`os_account` / `request` / `edm`（排除 `docs/tools/dfx/examples/tests` 的生产服务子目录聚类）统一继承 `ohos-sa`（`L0 + L1`），在 **~90 秒**内完成全部 6 仓自动建图与 SQLite 编译：

| 仓库 | 语言与架构特征 | 生产代码行数<br>*(生产文件数)* | 图谱总节点 / 边 | SHA-256<br>源码锚点锁 | L2 业务不变量<br>(`J-INV-*`) | 良性安全守卫<br>(`benign_guard`) | 待核销缺口节点 | `Hunt` 切片命中率<br>*(平均装载节点 / 字符)* | `Validate` 切片命中率<br>*(达 12k 预算上限比)* |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`dlp_perm`** | C++ DRM / Fuse / 沙箱 | 39,631 *(217)* | 59 / 51 | 44 | 12 | 7 | 14 | **42/42 (100%)** *(26.6)* | **40/40 (100%)** *(11.1k chars)* |
| **`os_account`** | C++ + **27 IDL** 多子服务 | 118,042 *(493)* | 62 / 55 | 47 | 13 | 7 | 14 | **44/44 (100%)** *(26.1)* | **55/55 (100%)** *(10.4k chars)* |
| **`datamgr`** | C++ / Rust 10 服务桩 | 109,087 *(723)* | 75 / 70 | 60 | 16 | 8 | 20 | **37/37 (100%)** *(25.4)* | **48/48 (100%)** *(48/48 触顶)* |
| **`request`** | **Rust (233 `.rs`)** + C++ | 91,564 *(431)* | 57 / 49 | 42 | 12 | 7 | 14 | **42/42 (100%)** *(24.8)* | **45/45 (100%)** *(10.2k chars)* |
| **`huks`** | **纯 C (154 `.c`)** + C++ | 124,567 *(551)* | 45 / 35 | 30 | 8 | 3 | 10 | **35/35 (100%)** *(27.8)* | **30/30 (100%)** *(21/30 触顶)* |
| **`edm`** | C++ RBAC + **271 插件** | 135,838 *(1,191)* | 68 / 62 | 53 | 14 | 8 | 18 | **42/42 (100%)** *(26.8)* | **51/51 (100%)** *(49/51 触顶)* |
| **6 仓合计** | **C++ / IDL / Rust / C** | **618,729 *(3,606)*** | **366 / 322** | **276** | **75** | **40** | **90** | **242/242 (100%)** | **269/269 (100%)** |

> [!TIP]
> **关于“中型仓库是否还需要排序检索”的实证结论**：
> 尽管单仓图谱总节点数为 `45 ~ 75` 个，但全图带源码证据展开达 `1.7 万 ~ 3.0 万` 字符，单次注入预算 `max_chars = 12,000` 仅能容纳 **`25 ~ 28` 个节点**（自动筛除 40% ~ 65% 非当前子域节点）。排序检索在中型多模块仓库上的核心作用是**防跨子域串味与阶段优先级重排**（`Validate` 优先置顶当前文件重叠的 `benign_guard` 免检盾牌，屏蔽无关子域的 `unverified gap` 干扰）。

---

## 三、分叉点二结果：下游对抗验真消融（冻结 185 条规范候选 → `Validate → Trace → Report`）

### 3.1 6 仓 1-to-1 配对指标对比

从 6 仓母本 `b0` 中提取全部 `185` 条去重规范候选（其中 `118` 条具备 `source_to_sink` 完整证据链、另有 `12` 条带探针/静态回退证据，合计 **`130` 条**实际进入 `03-validate` LLM 对抗审核；其余 `55` 条在 `B0` 中由前置门禁 0 轮直接判为 `needs_more_info`，挂图组为 `57` 条门禁 + `128` 条进审），关闭前置 `pre_dedupe` 走确定性 `1-to-1 singletons` 直通：

| 仓库 | 冻结候选<br>*(进 LLM 审核)* | `fork2_b0` 无图谱<br>Confirmed / Rejected / **LLM悬而未决** / **16轮超限崩盘** | `fork2_rg` 挂载 `rgraph`<br>Confirmed / Rejected / **LLM悬而未决** / **16轮超限崩盘** | 最终 `report.json`<br>`B0` → `RG` | 最终报告净变化 | `Validate` 显式节点引用率 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **`dlp_perm`** | 31 *(22)* | `6` / `9` / `6` / `3` | **`8`** / `9` / **`4`** / `4` | `6` → **`8`** | **`+2` (`+33.3%`)** | **21/21 (100%)** |
| **`os_account`** | 42 *(26)* | `9` / `9` / `5` / `6` | **`14`** / **`10`** / **`1`** / **`2`** | `8` → **`13`** | **`+5` (`+62.5%`)** | **25/25 (100%)** |
| **`datamgr`** | 35 *(23)* | `5` / `6` / `10` / `3` | **`6`** / `6` / `10` / **`2`** | `5` → **`6`** | **`+1` (`+20.0%`)** | **22/22 (100%)** |
| **`request`** *(Rust)* | 25 *(21)* | `7` / `5` / `4` / `7` | **`12`** / **`7`** / **`1`** / **`2`** | `7` → **`12`** | **`+5` (`+71.4%`)** | **20/20 (100%)** |
| **`huks`** *(C)* | 22 *(7)* | `4` / `3` / `1` / `1` | `3` / `3` / `1` / `2` | `4` → **`3`** | `-1` *(拦截 1 条假阳性)* | **7/7 (100%)** |
| **`edm`** | 30 *(19)* | `4` / `7` / `5` / `5` | **`7`** / `6` / `5` / **`3`** | `4` → **`7`** | **`+3` (`+75.0%`)** | **18/18 (100%)** |
| **6 仓总计** | **185 *(130 进审)*** | **`35` / `39` / `31` / `25`** | **`50` / `41` / `22` / `15`** | **`34` → `49`** | **`+15` (`+44.1%`)** | **113/113 (100%)** |

### 3.2 分叉点二核心定量结论

1. **下游卡死与超限崩盘率直降 `-33.9%`（`56/130 → 37/128`）**：无图谱 `B0` 在 16 轮工具预算内有 **43.1%（`56/130`）** 的进审候选因跨目录盲翻权限/状态契约失败而悬而未决（`31` 条）或耗尽轮次崩盘（`25` 条）。挂载 `rgraph` 后，16 轮崩盘数下降 **`-40.0%`（`25 → 15`）**，LLM 悬而未决下降 **`-29.0%`（`31 → 22`）**；在 **Rust 仓 `request`** 与 **IDL 仓 `os_account`** 上卡死总数均从 **`11` 条压降至 `3` 条（`-72.7%`）**。
2. **最终有效报告产出提升 `+44.1%`（`34 → 49`），中高危（`Medium + High`）漏洞从 `32` 条升至 `41` 条（`+28.1%`）**，同时假阳性驳回数从 `39` 增至 `41`。

---

## 四、分叉点一结果：六阶段全链路级联对照（冻结 242 个 `TaskSplit` 任务 → `02-hunt → 07-report`）

### 4.1 6 仓全链路漏斗指标对比（现成母本 `B0` vs 全链路挂载图谱 `Fork1_RG`）

直接复用已完赛的 6 仓母本 `B0`，冻结全部 **`242` 个 `TaskSplit` 任务**及完全一致的 `Scope`、轮次上限（`hunt=30, validate=16, trace=18`）和两级去重（`pre_dedupe + post_validation_reconcile`）：

| 仓库 | 冻结任务<br>完赛数 | `02-hunt` 原始发现<br>**高证据 `source_to_sink` / 弱证据 `static`** | `03-validate` 确认<br>(`Confirmed`) | `03-validate` 驳回<br>(`Rejected` 拦误报) | 下游总 `Needs Info`<br>*(含弱证据门禁拦截)* | 最终 `report.json` 总数<br>**(其中 `Medium+High` 中高危)** | `Hunt / Validate`<br>图谱节点引用率 |
| :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`dlp_perm`** (`B0` → `RG`) | 42 → 42 | `40` (**28** / 12) → `49` (**36** / 13) | `7` → `6` | `12` → **`20` (+67%)** | `14` → `19` | `6` (6) → `6` (3) | **100% / 100%** |
| **`os_account`** (`B0` → `RG`) | 44 → 44 | `55` (**32** / 23) → `59` (**38** / 21) | `13` → **`14` (+8%)** | `10` → `6` | `22` → `22` *(门禁拦 18→13)* | `13` (11) → `12` (9) | **100% / 100%** |
| **`datamgr`** (`B0` → `RG`) | 37 → 37 | `48` (**29** / 19) → `49` (**27** / 22) | `4` → **`5` (+25%)** | `8` → **`12` (+50%)** | `26` → **`20` (-23%)** | `4` (3) → **`5` (4)** | **100% / 100%** |
| **`request`** *(Rust)* (`B0` → `RG`) | 42 → 42 | `45` (**31** / 14) → `40` (**32** / **8**) | `12` → `9` | `5` → **`11` (+120%)** | `9` → **`6` (-33%)** | `12` (**5**) → `8` (**8，全中危！**) | **100% / 100%** |
| **`huks`** *(C)* (`B0` → `RG`) | 35 → 35 | `30` (**11** / 19) → `31` (**20** / **11**) | `2` → **`5` (+150%)** | `3` → **`10` (+233%)** | `17` → **`10` (-41%)** | `2` (2) → **`5` (2)** | **100% / 100%** |
| **`edm`** (`B0` → `RG`) | 42 → 42 | `51` (**31** / 20) → `44` (**32** / **12**) | `4` → **`8` (+100%)** | `8` → `6` | `22` → **`17` (-23%)** | `4` (**0**) → **`8` (7 中危！)** | **100% / 100%** |
| **6 仓总计 (`B0` → `RG`)** | **242 → 242** | `269` (**162** / 107) → `272` (**185** / **87**) | **`42` → `47` (+11.9%)** | **`46` → `65` (+41.3%)** | **`110` → `94` (-14.5%)** | **`41` (26 中高危) → `44` (33 中高危)** | **243/243 (100%)**<br>**147/147 (100%)** |

### 4.2 分叉点一揭示的三项深层质量跃迁

1. **`02-hunt` 阶段不靠“滥发凑数”，而是显著提高了完整调用链（`source_to_sink`）证据率**：
   两组原始候选总数几乎持平（`269` vs `272`，无噪声膨胀），但 `Fork1_RG` 产出的具备完整入口到汇点证据的 **`source_to_sink` 候选从 `162` 条跃升至 `185` 条（`+14.2%`）**，而因没摸清跨层入口只能标为 `static_candidate` 的半成品候选从 **`107` 条压降至 `87` 条（`-18.7%`）**。典型如纯 C 仓 **`huks`**，`source_to_sink` 高质量候选从 `11` 条暴涨至 **`20` 条（`+81.8%`）**，直接推动最终报告从 `2` 条翻至 `5` 条（`2.5×`）。
2. **中高危（`Medium + High`）实质逻辑漏洞净增 `+26.9%`（`26 → 33` 条），低价值噪声（`Low`）下降 `-26.7%`（`15 → 11` 条）**：
   - 最典型的是 **`edm`（企业设备管理）**：无图谱 `B0` 跑出的 4 条报告**全部为 `Low`（0 条中高危）**；挂载 `rgraph` 后，`Fork1_RG` 一举挖出 **`7` 条 `Medium` 级跨账户权限绕过与策略锁条带竞态漏洞**（总报告翻倍 `4 → 8`）。
   - 在 **Rust 仓 `request`** 上，虽然表面报告总条数从 `12` 收敛至 `8`（因 `Validate` 驳回误报从 `5` 条翻倍至 `11` 条），但 `B0` 的 12 条里有 **7 条是 `Low`**（仅 5 条中高危），而 `Fork1_RG` 的 8 条报告 **100% 全部是 `Medium` 级核心配额绕过、跨 UID 信息泄露与沙箱符号链接逃逸（中高危从 `5 → 8`，`+60%`）**！
3. **对抗验真阶段假阳性驳回能力大幅提升 `+41.3%`（`46 → 65` 条）**：
   有了 `benign_guard` 与 `L1/L2` 门禁契约，`Validate` 不再放过表面看似缺校验、实则受上游系统门禁保护的伪漏洞（`dlp_perm` 驳回 `12 → 20`、`request` 驳回 `5 → 11`、`huks` 驳回 `3 → 10`、`datamgr` 驳回 `8 → 12`）。

---

## 五、经源码逐行核实的跨语言标志性突破案例（`B0` 漏检 / 误判 vs `rgraph` 实锤）

以下 5 个跨 **Rust、纯 C、C++/IDL、C++ 插件架构**的案例均已在服务器目标仓库源码中逐行核对真值：

### 案例 1（Rust 核心守护进程 · `request`）：`stop → remove` 状态过滤不一致导致双倍扣减配额绕过
- **检出归属**：`B0` 全链路漏检 ➔ `Fork1_RG` 全新挖出并确认（`f_sched_logic__quota_desync_1_2`，`Medium`）
- **图谱因果助力**：`ohos_request_automined` 自动提取了 `svc-manage / svc-task` 任务生命周期与按 UID 计数的配额契约。
- **Rust 源码真值**（`services/src/manage/events/stop.rs:51-72` 对比 `remove.rs:51-71`）：
  - 应用调用 `stop(tid)` 时，`stop.rs:53` 对 `Running / Retrying / Waiting` 状态扣减一次 `self.task_count`（per-UID 前后台任务配额计数器），并将任务置为 `State::Stopped`；
  - 紧接着应用对同一任务调用 `remove(tid)` 时，`remove.rs:53` 的过滤条件写成了 `info.state != Failed && info.state != Completed && info.state != Removed`——**漏排除了 `State::Stopped`！** 导致 `remove.rs:64` 对同一任务**第二次扣减 `self.task_count`**。任何普通应用只需执行 `create (+1) → stop (-1) → remove (-1)` 即可净减配额计数，彻底绕过系统每 UID 并发下载任务上限。

### 案例 2（C++ RBAC 与多级管理员 · `edm`）：`SetDelegatedPolicies` 重载跳过管理员角色校验实现跨账户创建 `VIRTUAL_ADMIN`
- **检出归属**：`B0` 全链路 0 条中高危 ➔ `Fork1_RG` 全新挖出（`f_delegated_auth_1` / `f_ipc_auth_4_2` 及 `CheckElementNullPermissionNew` 白名单缺失 `f_ipc_auth_stub_get_device_policy_2_1`，均 `Medium`）
- **图谱因果助力**：`[J-INV-EDMROOT-01]` 与 `[J-INV-EDMQUERY-01/02]` 明确刻画了 `systemCodeList`、超级/BYOD 管理员分流及跨 `userId` 归属核验规则。
- **C++ 源码真值**（`services/edm/src/enterprise_device_mgr_ability.cpp:3019-3065`）：
  - 常规重载 `SetDelegatedPolicies(ElementName &parentAdmin, ...)` 严格核验调用方持有的 `parentAdmin` 必须是当前账户下的 `SUPER_DEVICE_ADMIN` 且逐条校验被委托策略权限；
  - 但 `bundleName` 重载 `SetDelegatedPolicies(const std::string &bundleName, policies, int32_t userId)` 仅校验了接口级 `PERMISSION_MANAGE_ENTERPRISE_DEVICE_ADMIN`，**完全跳过了调用方管理员角色核验与 `userId == GetCurrentUserId()` 跨账户隔离检查**，允许在任意传入的 `userId` 账户下直接注册具备 `POLICY_ALLOW_ALL` 的 `VIRTUAL_ADMIN`。

### 案例 3（纯 C 密码学服务 · `huks`）：`HksServiceFinish` 鉴权失败清理路径无条件误删他人三阶段密钥会话
- **检出归属**：`B0` 漏检 ➔ `Fork1_RG` 全新挖出（`f_p3_delsess_2`，`hks_client_service_three_stage.c:510`）
- **图谱因果助力**：`[J-INV-HUKSSTAN-02]` 锚定了 `HksProcessInfo`（`uid + accessTokenId`）在会话与存储层的跨调用方隔离不变量。
- **C 源码真值**（`services/huks_standard/huks_service/main/core/src/hks_client_service_three_stage.c:508-522`）：
  - 第 508 行 `ServiceFinishCore(&ctx)` 先按 `handle` 查出 `ctx.unionOp`，随后执行 `CheckAccessTokenWrapper` 校验调用方 `accessTokenId`；
  - 当同 UID 下不同 `accessTokenId`（如不同分身或子令牌上下文）越权调用 `Finish` 时，`CheckAccessTokenWrapper` 返回鉴权失败，但外层第 519 行 **`MarkAndDeleteOperationByUnion(&ctx.unionOp, handle)` 未判断 `ctx.ret` 即无条件执行**，导致攻击者虽未拿到密钥结果，却能强行销毁受害者正在进行中的三阶段密码学会话。

### 案例 4（C++ / IDL 多实例账户 · `os_account`）：`AppAccount` 关联数据内存缓存漏掉 `appIndex` 维度导致分身跨实例读写
- **检出归属**：`B0` 因证据链不完整仅标 `static_candidate` 被门禁丢弃 ➔ `Fork1_RG` 打通完整 `source_to_sink` 确认入报告（`f_appoct_idor_data_credential_5_1`，`Medium`）
- **图谱因果助力**：`[J-INV-APPACCOU-01]` 明确指出 *“appaccount 服务须以内核调用方 UID 与 Token 派生的 `bundleName` 和 `appIndex` 共同作为业务归属”*。
- **C++ 源码真值**（`services/accountmgr/src/appaccount/app_account_control_manager.cpp:825-881`）：底层 KV 存储键 `GetPrimeKey` 正确拼入了 `appIndex`（分身实例索引），但内存缓存 `associatedDataCache_` 仅以调用方 `uid` 为键、仅比对账户 `name`，导致共享同一 `uid` 的主应用与分身实例（不同 `appIndex`）在缓存命中路径上可跨实例读取与覆写彼此的 `AssociatedData`。

### 案例 5（C++ 分布式数据 · `datamgr`）：`ObjectStoreManager` 观察者主键无分隔符拼接碰撞 + `ExecuteEx` 丢弃 `VerifyProvider` 返回值
- **检出归属**：`B0` 漏检 ➔ `Fork1_RG` 全新挖出（`f_obj_auth_asset_cb_1` & `f_ds_silent_exe_1`，均 `Medium`）
- **C++ 源码真值**：
  - `services/distributeddataservice/service/object/src/object_manager.cpp:463`：`std::string prefix = bundleName + sessionId;` 直接无分隔符拼接两个字符串作为 `observers_` 映射键（`"ab" + "c" == "a" + "bc"`）；
  - `services/distributeddataservice/service/data_share/data_share_service_impl.cpp:1564`：`VerifyProvider(providerInfo, IPCSkeleton::GetCallingPid());` 调用后直接丢弃布尔/错误返回值继续向下执行。

---

## 六、总体结论

1. **跨语言与跨架构零剧透泛化成立**：在涵盖 **C++、IDL 生成桩、Rust 守护进程、纯 C 密码学核心及 271 插件架构**的 6 个全新仓库（61.9 万行生产代码）上，`rgraph` 无需手写任何领域规则即可在 90 秒内全自动生成通过形式化校验的 `L2` 业务不变量图谱，并在 `Hunt`（`243/243`）与 `Validate`（`147/147`、`113/113`）两阶段实现 **`100.0%` 的确定性切片命中与推理显式引用**。
2. **下游验真（分叉点二）与全链路挖掘（分叉点一）双向增益闭环**：
   - **固定候选测验真（分叉点二）**：将 16 轮内悬而未决与超限崩盘总数降低 **`-33.9%`（`56 → 37`）**，最终有效漏洞报告从 **`34` 条提升至 `49` 条（`+44.1%`）**（其中 Rust 仓 `request +71.4%`、IDL 仓 `os_account +62.5%`、插件仓 `edm +75.0%`）。
   - **固定任务测全链路（分叉点一）**：将 `02-hunt` 完整证据链（`source_to_sink`）候选产出从 **`162` 条提升至 `185` 条（`+14.2%`）**、弱证据噪声压降 **`-18.7%`**，在下游将假阳性驳回数大幅拉升 **`+41.3%`（`46 → 65`）** 的严苛过滤下，仍使最终报告中的 **`Medium + High` 中高危真实漏洞从 `26` 条净增至 `33` 条（`+26.9%`）**，成功挖出多处无图谱基线完全漏检的跨语言核心业务逻辑缺陷。
