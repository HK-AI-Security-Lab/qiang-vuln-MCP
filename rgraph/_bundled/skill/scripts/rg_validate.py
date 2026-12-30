#!/usr/bin/env python
"""推理图谱一致性校验(通用 DAG,独立可执行,不依赖 pytest)。格式见docs/SCHEMA.md。

**通用骨架**(任何项目都强制,无需配置):
1. 必填核心字段:id / kind / statement / deps / status(statement 非空)。
2. kind ∈ {fact, inference, decision, question}(建号后不可变)。
   status 按 kind 取词表(可用 config `status_values_by_kind` 覆盖):
     fact/inference: proven/verified/conditional/unverified/retracted
     decision:       active/inactive
     question:       open/answered/dropped
3. 依赖图无环(DAG);所有 deps 指向存在的节点;inference/decision 必须有非空 deps
   (fact/question 可作根)。节点 id 唯一。
4. **两个正交维度铁律**:
   - 任何节点都**不得依赖 question**(question 无真值,不能当前提)。
   - `answered` 的 question 必带 `answered_by`(指向存在节点)。
5. 不确定性传播:verified/proven 的 claim(fact/inference)不得依赖 unverified/retracted/**conditional**
   的 claim —— 依赖一条未证的前提,本来就最多只能是 conditional,不可能是 verified。
   (decision 的 status 是生命周期、不受 deps 不确定性约束。)
6. 顶层含非空 changelog(每条 date 为字符串 + change)。
7. **反向指针目标一致性**:`answered_by` 不得指向 retracted/inactive/dropped 的节点(答案倒了逼 question 重开);
   `replaced_by`/`retracted_by` 指向存在节点。(见 docs/LIFECYCLE.md §3)
8b. **references 指针**:「我引用它」而非「我以它为前提」——list、指向存在的节点、不得指向自己、
   不得与 deps 重复。**不传播不确定性**(口径同 targets)。为什么需要:有一类节点是在**陈述论证的
   状态**(「把这条界用到攻击上需要某条未证假设」),它并不假设那条成立,恰恰断言它没被证明;
   若写进 deps 就会继承对方的不确定性,于是「X 未被证明」这句话本身永远无法标为已证 ——
   而且把**已知缺口**与**未知缺口**染成同一种灰。真当前提用的仍必须走 deps。
8. **targets 指针合法**:`targets`(某 decision/inference "瞄准要解决"的 question)只能是 list、其每一项
   必须是存在的 `question`;question 自身不得有 targets。它**不是 deps**(不受"不得依赖 question"约束、
   不传播不确定性),是 `answered_by` 的规划期前身。
9. **deductive 矛盾协议**:derivation=deductive 的 inference 被 retracted、但其 claim 前提全 verified = 逻辑
   矛盾,红——须撤某前提/补隐藏前提/改 defeasible 消解。(见 docs/LIFECYCLE.md §6)
10. **挂 verification = 宣称本条可被完整验证**:claim 的 status 属未证类、却挂着 `verification`,
   自相矛盾,红。形式化只覆盖一部分是常态、也正当,但**要在图上表达**——把已证的那块拆成独立
   节点(或还给已有的更窄节点),本条只保留依赖。不给文本出口:写在 statement 里的理由机器读不到,
   "故意标未证"与"声明过期了"就无从分辨。这条同时防"覆盖率错觉":挂一条 verification 上去,
   节点看着就像验过了。
11. **provenance 与 basis 不得打架**:`provenance` 说这条怎么来的,`basis` 说凭什么信。二者正交,
   但自己测出来/观察到的东西**不可能**同时是「第三方论文的未核结论」或「教科书事实」——
   measurement/observation 配 third-party-*/textbook/paper-proof,红。否则「取消第三方论文」
   会把自家实测一起打掉,而真第三方反倒漏网,两头都不准。
12. **反例必须消解**:claim 的 `counter_evidence`(与本条相反的实测)是 list,每项是映射、
   `evidence` 非空,`resolved_by` 若写了必须指向存在的、不是自己的节点。**status 为 verified/proven
   时,每一项都必须有 `resolved_by`** —— 否则图上同时躺着"它成立"和"实测它不成立",红。
   为什么是硬校验:两个 agent 一正一反时,先到的那份往往已经把节点标成 verified,
   后到的反例没有任何规则逼人回头对账,两份结论就这样在图里共存(白盒合并图里真实发生过)。
   (见 docs/LIFECYCLE.md §6b)
13. **冲突声明必须对账**:`conflicts_with`(仅 claim)是 list,每项指向存在的、不是自己的 claim,且不得
   同时在 deps 里。**本条与对方都是 verified/proven = 红** —— 两条互相矛盾的断言不可能都站得住。
   为什么需要:`counter_evidence` 要有人意识到"这个实测反驳了那条断言"才会记;两张图合并后,
   结论相反的两个节点往往各自独立、互不引用,没有任何东西会触发。这个指针让"它们在争同一件事"
   成为机读事实。(见 docs/WORKFLOW.md「合并两张图」)
12. **conditional 必须指得出条件**:标 `conditional` 的 claim,deps 里至少有一条未证/条件成立的
   前提。「条件成立」= 这一步站得住、只差某条前提,那条前提就得在图上指得出来,否则它跟
   「没人证过」没有区别,只是换了个好听的词。与铁律 10 合起来,把「部分验证的糊涂节点」整个消灭:
   要么完整站得住,要么把欠的那块拆成独立的未证节点、自己降为 conditional 并指向它。
13. **只有 fact 能自立,inference 必须推得出来**:`inference` 至少要有一条 claim(fact/inference)
   依赖。fact 的凭据在图外(日志/论文/实验),所以可以自称成立;inference 的凭据在图内,
   就是那几条前提。没有 claim 前提的 inference 是在宣称"我是推出来的"却指不出从什么推 ——
   它其实是一条 fact 或假设,只是穿了推论的衣服。decision 不算前提(那是"我们选了什么",
   不是"什么为真");常见成因是边反了:某条推论其实是某个决策的**理由**,该由决策依赖它。
   这条的实际价值是**让"灰"变得可行动**:fact 灰了去补证据,inference 灰了去看前提。

**项目方言**(全部可选,yaml 顶层 `config:` 块声明;不声明则跳过):
- `required_fields` / `node_id_pattern` / `domain_pattern`
- `id_prefix_by_kind`: {kind: 前缀} —— 校验 id 前缀与 kind 一致(抓"走私犯")
- `status_values_by_kind`: {kind: [值,...]} —— 覆盖某 kind 的 status 词表
- `fact_provenance_values` / `inference_derivation_values` / `decision_by_values`
- `require_repro_for_provenance` / `forbid_provenance_dep`
- `verification_methods`: [lean, coq, …] —— 限定 `verification.method` 词表(不声明=不限)

**可选节点字段 `verification`**(纯增量;不写 = 老行为不变):claim 的 `verified` 背后
有**机器可重跑**的形式化证明时,在此登记检查器与位置::

    verification:
      - method: lean
        path: lean/MyProj/Bridge.lean   # 仓库相对路径
        decl: MyProj.bridge_identity             # 完全限定声明名
        expect_axioms: [propext, Classical.choice, Quot.sound]   # 可选

本校验器只做**结构**校验(字段齐不齐、词表对不对);真去跑证明是 `rg_verify.py` 的事
—— 校验器不该依赖任何证明工具链,否则没装 Lean 的项目连图都验不了。

用法::  python rg_validate.py --yaml <path/to/reasoning-graph.yaml>
"""

from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path
from typing import Any

import yaml

VALID_KINDS = {"fact", "inference", "decision", "question"}
CLAIM_KINDS = {"fact", "inference"}  # 有真值的断言
ROOTABLE_KINDS = {"fact", "question"}  # 允许空 deps
# claim 的可信度分三档(外加 retracted)。**`proven` 与 `verified` 不是同义词**:
#   proven   —— 有机器可重跑的形式化证明背书(必须配 `verification` 条目)
#   verified —— 有经验证据(实测/复现/外部终态证据),但没有机器证明
#   unverified —— 只是推理,或依赖尚未独立核实的外部结论
# 把两者挤在一个 `verified` 里,读者在图上就分不出"测过"和"证过" —— 而这两者
# 的证据强度差一个量级。
DEFAULT_STATUS_BY_KIND = {
    "fact": {"proven", "verified", "conditional", "unverified", "retracted"},
    "inference": {"proven", "verified", "conditional", "unverified", "retracted"},
    "decision": {"active", "inactive"},
    "question": {"open", "answered", "dropped"},
}
# `basis` 回答"凭什么信",与 status("现在信不信")正交。分开之后才可能按证据
# 类别整体撤销信任 —— 比如"第三方论文的结论我一概不认",一勾就能看到图塌成什么样。
# 排序即证据强度,从强到弱:
BASIS_VOCAB = {
    "machine-proof",       # 机器证明,可重跑(Lean/mathlib)
    "third-party-formal",  # 第三方结论,但对方有可引用的形式化
    "spec",                # 外部规范/标准文档的定义性内容(NIST、RFC…)
    "stated",              # 原文明示的定义或设定 —— 定义无真假,只可能被抄错
    "experiment",          # 自家实测:我们的代码跑出来的
    "computation",         # 符号/数值计算、枚举搜索
    "paper-proof",         # 被研究论文自己给的证明,我们读过但没形式化
    "third-party-paper",   # 第三方论文结论,无形式化,我们没核过
    "heuristic",           # 建模假设:独立性、随机预言、经验估计
    "textbook",            # 教科书/标准数学事实
}
# 传播豁免:**已废弃,永远为空**。曾经是 {"machine-proof"} —— 理由是"Lean 定理在
# 证明器里是无条件的,图上那条边是出处不是前提"。这个理由在只有"成立/不成立"两格时
# 说得通;有了 `conditional` 之后它就成了漏洞:一条**用着某条已撤销公理**的机器证明,
# 靠这条豁免照样能挂 `proven` 而不被追问。实测撞见过一例(SVP 的 J25 用着已被 J32
# 取代的 `External.summable_rho` 公理,却一直显示 proven)。
#
# 更要紧的是 viewer **从来没有**这条豁免 —— 于是同一张图,校验器说合法、页面上标成
# 条件成立。口径分家过一次,就再也不敢信任何一边。留空集而不是删掉,是为了让这段
# 说明留在原地:下次有人想加豁免时,先读这段。
PROPAGATION_EXEMPT_BASIS: set[str] = set()

# `conditional`(条件成立):**这一步本身站得住,但它压着一条未证的前提**。
# 例:"存在一个代价为 2^{cn} 的算法"——推理没毛病,可"存在算法"要有计算模型才谈得上,
# 而论文没给。这既不是成立也不是失败,而是一条条件定理("若接受 X,则本条成立"),
# 密码学里的归约就长这样,压成任何一边都是丢信息。
#
# 有了这一格,就不必再容忍"部分验证"的糊涂节点:一条推论要么完整站得住,
# 要么**把欠的那块拆成独立的未证节点**、自己降为 conditional。缺口因此成为
# 图上的一等公民 —— 能被数、能被看见、能沿边传播。
#
# 它在传播上算"不确定"(下游最多也只能是 conditional),所以铁律 5 原封不动:
# verified 仍然不得依赖任何不确定的东西 —— 依赖未证的节点本来就不该标 verified。
UNCERTAIN_CLAIM_STATUSES = {"unverified", "retracted", "conditional"}
CERTAIN_CLAIM_STATUSES = {"proven", "verified"}
# conditional 与 unverified 的区别:前者**必须**指得出自己压着哪条未证前提
# (否则它凭什么说自己"只差这一步"),后者是"没人证过它"。
# verification.origin:这份形式化证明是谁写的。
#   upstream —— 随被形式化的材料一起来的(论文自带的证明工程、上游库里的定理)
#   own      —— 本项目补的
# 形式化他人成果时这个区分是承重的:「论文自己证过」和「论文没证、我们补上」
# 对读者的意义完全不同,不该在图上长得一模一样。
VERIFICATION_ORIGINS = {"upstream", "own"}
CORE_REQUIRED_FIELDS = {"id", "kind", "statement", "deps", "status"}
# 可执行引用:`相对路径::标识符`。写成这个形式 = 宣称"这条能被跑/被查到"。
EXEC_REF_RE = re.compile(r"([\w./\-]+\.\w+)::([A-Za-z_]\w*)")


def _defines_name(path: Path, name: str) -> bool:
    """文件里有没有定义这个名字(跨语言的粗判:def/function/theorem/lemma/def 等)。"""
    try:
        src = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return False
    return re.search(rf"^\s*(?:async\s+)?(?:def|function|class|theorem|lemma|abbrev|instance)\s+{re.escape(name)}\b",
                     src, re.M) is not None


def _nodes_by_id(data: dict[str, Any], errs: list[str]) -> dict[str, dict[str, Any]]:
    by_id: dict[str, dict[str, Any]] = {}
    for node in data.get("nodes", []) or []:
        node_id = node.get("id")
        if node_id in by_id:
            errs.append(f"重复节点 id: {node_id}")
            continue
        by_id[node_id] = node
    return by_id


def validate(data: dict[str, Any], repo_root: Path | None = None) -> list[str]:
    errs: list[str] = []

    if not isinstance(data, dict):
        return ["yaml 顶层必须是 dict"]
    if "nodes" not in data:
        errs.append("yaml 必须有 nodes 列表")
        return errs

    cfg = data.get("config") or {}
    by_id = _nodes_by_id(data, errs)
    status_by_kind = {**DEFAULT_STATUS_BY_KIND}
    for k, v in (cfg.get("status_values_by_kind") or {}).items():
        status_by_kind[k] = set(v)

    # ── 通用骨架:必填字段 + kind + 按 kind 的 status ─────────────────────────────
    required_fields = CORE_REQUIRED_FIELDS | set(cfg.get("required_fields", []) or [])
    for node in by_id.values():
        nid = node.get("id")
        missing = required_fields - node.keys()
        if missing:
            errs.append(f"{nid}: 缺字段 {missing}")
        if not node.get("statement"):
            errs.append(f"{nid}: statement 不能为空")
        kind = node.get("kind")
        if kind not in VALID_KINDS:
            errs.append(f"{nid}: kind 非法 {kind}(应 ∈ {sorted(VALID_KINDS)})")
            continue
        allowed = status_by_kind.get(kind, set())
        if node.get("status") not in allowed:
            errs.append(
                f"{nid}: kind={kind} 的 status 必须 ∈ {sorted(allowed)},当前 {node.get('status')!r}"
            )

    # id 前缀 ↔ kind(config;抓"走私犯"如 fact 挂 U 前缀)
    id_prefix = cfg.get("id_prefix_by_kind") or {}
    for node in by_id.values():
        kind = node.get("kind")
        pfx = id_prefix.get(kind)
        if pfx and isinstance(node.get("id"), str) and not node["id"].startswith(pfx):
            errs.append(f"{node.get('id')}: kind={kind} 的 id 应以 {pfx!r} 开头(id 前缀与 kind 不符)")

    # id / domain 正则(config)
    id_pat = cfg.get("node_id_pattern")
    if id_pat:
        rx = re.compile(id_pat)
        for node in by_id.values():
            if not (isinstance(node.get("id"), str) and rx.match(node["id"])):
                errs.append(f"{node.get('id')}: id 不匹配 node_id_pattern {id_pat!r}")
    dom_pat = cfg.get("domain_pattern")
    if dom_pat:
        rx = re.compile(dom_pat)
        for node in by_id.values():
            dom = node.get("domain")
            if dom is not None and not (isinstance(dom, str) and rx.match(dom)):
                errs.append(f"{node.get('id')}: domain 不匹配 {dom_pat!r}(当前 {dom!r})")

    # ── basis:确定性主张必须交代凭什么 ──────────────────────────────────────
    # 不强制的话,basis 会漏成一半有一半没有,按类撤销信任时那一半就静默逃脱检查 ——
    # 比"没有这个字段"更糟,因为看上去像是查全了。
    for node in by_id.values():
        if node.get("kind") not in CLAIM_KINDS:
            continue
        b = node.get("basis")
        if b is not None and b not in BASIS_VOCAB:
            errs.append(f"{node.get('id')}: basis={b!r} 不在词表内 —— "
                        f"可选 {sorted(BASIS_VOCAB)}")
        if node.get("status") in CERTAIN_CLAIM_STATUSES and not b:
            errs.append(f"{node.get('id')}: status={node.get('status')} 却没有 basis —— "
                        "确定性主张必须交代凭什么(实测?引用?机器证明?),"
                        "否则无法按证据类别复核或整体撤销信任")

    # ── `proven` 必须有机器证明背书 ─────────────────────────────────────────────
    # 不加这条,`proven` 就只是换了个词的自我声明,和 `verified` 没有区别。
    # 有 `verification` 条目才谈得上"机器可重跑",也才轮得到 rg_verify 去跑它。
    for node in by_id.values():
        if node.get("status") == "proven" and not node.get("verification"):
            errs.append(f"{node.get('id')}: status=proven 但没有 verification 条目 —— "
                        "proven 的含义是'有机器可重跑的形式化证明',没有条目就无从跑起;"
                        "若只是有经验证据,应标 verified")

    # ── deps 完整性 + question 铁律 ───────────────────────────────────────────────
    for node in by_id.values():
        kind = node.get("kind")
        if kind not in ROOTABLE_KINDS and not node.get("deps"):
            errs.append(f"{node.get('id')}(kind={kind})必须有非空 deps")
    # ── 铁律 13:只有 fact 能「自己声称成立」,inference 必须推得出来 ──────────────
    # fact 是**观察/测量/引用**——它的凭据在图外(日志、论文、实验),所以可以自立;
    # inference 是**推导**——它的凭据在图内,就是那几条前提。一条没有任何 claim 前提的
    # inference,等于宣称"我这条是推出来的",却指不出从什么推的:它其实是一条 fact
    # (或一条假设),只是穿了推论的衣服。这类节点最伤的地方在于**看不出该去查什么** ——
    # 状态是灰的时,fact 该去补证据,inference 该去看前提;分不清就无从下手。
    # decision/question 不算前提:决策是"我们选了什么",不是"什么为真"。
    for node in by_id.values():
        if node.get("kind") != "inference":
            continue
        claim_deps = [d for d in (node.get("deps") or [])
                      if by_id.get(d, {}).get("kind") in CLAIM_KINDS]
        if not claim_deps:
            got = [f"{d}({by_id.get(d, {}).get('kind', '不存在')})" for d in (node.get("deps") or [])]
            errs.append(
                f"{node.get('id')}(kind=inference)没有任何 claim(fact/inference)依赖"
                f"{'——deps 只有 ' + '、'.join(got) if got else '(deps 为空)'}:"
                f"推论必须推得出来。若它本就是自立的观察/引用,改 kind=fact;"
                f"若它是某条决策的**理由**,那是决策依赖它,不是它依赖决策(边反了)"
            )

    for node in by_id.values():
        for dep in node.get("deps", []) or []:
            d = by_id.get(dep)
            if d is None:
                errs.append(f"{node.get('id')} 依赖了不存在的节点 {dep}")
            elif d.get("kind") == "question":
                errs.append(
                    f"{node.get('id')} 依赖了 question {dep}——question 无真值、不得被当依赖前提"
                )

    # 无环(DFS 三色)
    WHITE, GRAY, BLACK = 0, 1, 2
    color = dict.fromkeys(by_id, WHITE)

    def visit(node_id: str, stack: list[str]) -> None:
        color[node_id] = GRAY
        stack.append(node_id)
        for dep in by_id[node_id].get("deps", []) or []:
            if dep not in by_id:
                continue
            if color[dep] == GRAY:
                errs.append("依赖图有环: " + " -> ".join([*stack, dep]))
            elif color[dep] == WHITE:
                visit(dep, stack)
        stack.pop()
        color[node_id] = BLACK

    for node_id in by_id:
        if color[node_id] == WHITE:
            visit(node_id, [])

    # ── 不确定性传播(仅 claim)────────────────────────────────────────────────────
    for node in by_id.values():
        if (node.get("kind") in CLAIM_KINDS
                and node.get("status") in CERTAIN_CLAIM_STATUSES
                # 机器证明豁免:Lean 定理在证明器里是无条件的,图上的边是出处不是前提
                and node.get("basis") not in PROPAGATION_EXEMPT_BASIS):
            for dep in node.get("deps", []) or []:
                d = by_id.get(dep)
                if d and d.get("kind") in CLAIM_KINDS and d.get("status") in UNCERTAIN_CLAIM_STATUSES:
                    errs.append(
                        f"{node.get('id')} 标 {node.get('status')},但依赖 {dep}(status={d.get('status')})"
                        f"——不确定性必须传播,不能标 verified"
                    )

    # ── provenance 与 basis 不得打架 ───────────────────────────────────────────
    # `provenance` 说这条**是怎么来的**,`basis` 说**凭什么信**。二者正交,但不是
    # 任意组合都讲得通:自己测出来/自己观察到的东西,**不可能**同时是"第三方论文
    # 的未核结论"或"教科书事实"。实测撞见过 3 条:evidence 明明指向本仓库的实验
    # 产物(某个 .c 生成的 tsv、某次端到端实验的 REPORT),basis 却写着
    # third-party-paper —— 于是"取消第三方论文"这个开关会把自家实测一起打掉,
    # 而真正的第三方引用反倒漏网,两头都不准。
    OWN_WORK_PROVENANCE = {"measurement", "observation"}
    EXTERNAL_BASIS = {"third-party-paper", "third-party-formal", "textbook", "paper-proof"}
    for node in by_id.values():
        if (node.get("provenance") in OWN_WORK_PROVENANCE
                and node.get("basis") in EXTERNAL_BASIS):
            errs.append(
                f"{node.get('id')}: provenance={node.get('provenance')}(自家实测/观察)"
                f"却配 basis={node.get('basis')}(外部来源)—— 自己测出来的东西不可能是"
                f"别人论文的未核结论;自家实测应配 experiment / computation"
            )

    # ── conditional 必须指得出自己压着哪条未证前提 ─────────────────────────────
    # 「条件成立」的含义是**这一步站得住,只差某条前提**。既然如此,那条前提就得在
    # 图上指得出来 —— 否则它跟"没人证过"没有区别,只是换了个好听的词。
    # 这条与铁律 10 一起,把"部分验证的糊涂节点"这个类别整个消灭:
    # 要么完整站得住(verified/proven),要么把欠的那块拆成独立的未证节点、
    # 自己降为 conditional 并指向它。
    for node in by_id.values():
        if node.get("kind") in CLAIM_KINDS and node.get("status") == "conditional":
            soft = [p for p in (node.get("deps") or [])
                    if (d := by_id.get(p)) and d.get("kind") in CLAIM_KINDS
                    and d.get("status") in UNCERTAIN_CLAIM_STATUSES]
            if not soft:
                errs.append(
                    f"{node.get('id')} 标 conditional,但 deps 里没有任何未证/条件成立的前提"
                    f" —— 「条件成立」得指得出条件是什么,否则应当直接标 verified/proven"
                )

    # ── 挂了 verification 就等于宣称「这条能被完整验证」────────────────────────
    # 约定:**节点上亮着形式化验证 = 这个节点的命题可以被完全验证**。
    # 于是「标未证、却挂着 verification」是自相矛盾的,不给任何文本形式的出口
    # (写在 statement 里的理由机器读不到,「故意标未证」与「声明过期了」在数据上
    # 就长得一模一样,校验器永远发现不了后者)。
    #
    # 真实情形通常是形式化只覆盖了命题的一部分 —— 这完全正当,**但要在图上表达**:
    #   · 那条定理若已有更窄的节点归属,就把 verification 还给它,本节点只留依赖;
    #   · 若没有,就为「已证的那一块」或「欠缺的那一块」单开一个节点,
    #     让缺口成为图上的一等公民(能被数、能被看见、能沿边传播)。
    # 好处是覆盖率不再有错觉:挂一条 verification 上去,节点就看着像验过了。
    #
    # **`conditional` 不在此列**,而且恰恰相反:那正是本规则要引导出的形态。
    # 「本条被完整机器验证 + 它压着一条图上写明的未证前提」——
    # 例:Lean 里证的是 `hAxiom → 结论`,而 `hAxiom` 是图上一个独立的未证节点。
    # 这是条件定理,不是部分验证:定理本身没有窟窿,窟窿在前提上,而且指得出来。
    # 若把它也判红,唯一的出路就是回去标 proven —— 把"压着假设"这件事重新藏起来。
    NO_VERIFICATION_STATUSES = UNCERTAIN_CLAIM_STATUSES - {"conditional"}
    for node in by_id.values():
        if (node.get("kind") in CLAIM_KINDS
                and node.get("status") in NO_VERIFICATION_STATUSES
                and (node.get("verification") or [])):
            errs.append(
                f"{node.get('id')} 标 {node.get('status')},却挂着 "
                f"{len(node.get('verification'))} 条 verification —— 挂 verification "
                f"即宣称本条可被完整验证,二者矛盾。若形式化只覆盖了一部分,"
                f"把那部分拆成独立节点(或还给已有的更窄节点),本条只保留依赖"
            )

    # answered question 必带 answered_by
    for node in by_id.values():
        if node.get("kind") == "question" and node.get("status") == "answered":
            ab = node.get("answered_by")
            if not ab:
                errs.append(f"{node.get('id')}: answered 的 question 必须有 answered_by")
            elif ab not in by_id:
                errs.append(f"{node.get('id')}: answered_by 指向不存在的节点 {ab}")

    # ── 12. 证据分裂(counter_evidence)──────────────────────────────────────────
    for node in by_id.values():
        ce = node.get("counter_evidence")
        if ce is None:
            continue
        nid = node.get("id")
        if node.get("kind") not in CLAIM_KINDS:
            errs.append(f"{nid}: 只有 claim(fact/inference)能带 counter_evidence,当前 kind={node.get('kind')!r}")
            continue
        if not isinstance(ce, list) or not ce:
            errs.append(f"{nid}: counter_evidence 必须是非空 list —— 没有反例就整个字段删掉")
            continue
        open_items = 0
        cond = node.get("conditions")
        if cond is not None and not str(cond).strip():
            errs.append(f"{nid}: conditions 写了键却是空的 —— 不写就整个删掉")
        for i, ent in enumerate(ce):
            where = f"{nid}.counter_evidence[{i}]"
            if not isinstance(ent, dict):
                errs.append(f"{where} 必须是映射(evidence/conditions/resolved_by),当前 {type(ent).__name__}")
                continue
            if not str(ent.get("evidence") or "").strip():
                errs.append(f"{where}: 缺 evidence —— 反例是什么实测、log 在哪")
            rb = ent.get("resolved_by")
            if rb is None:
                open_items += 1
            elif rb == nid:
                errs.append(f"{where}: resolved_by 不能指向自己")
            elif rb not in by_id:
                errs.append(f"{where}: resolved_by 指向不存在的节点 {rb}")
        if open_items and node.get("status") in CERTAIN_CLAIM_STATUSES:
            errs.append(
                f"{nid}: status={node.get('status')},但有 {open_items} 条相反实测(counter_evidence)未消解 —— "
                f"消解之前本条只能是 unverified。按顺序查:复现反例 → 怀疑前提 → 前提都过了才断定漏了条件 → "
                f"弄一个正例做差异法;找到后把条件落到它挂的地方,在该项写 resolved_by(见 LIFECYCLE §6b)"
            )

    # ── 13. 冲突声明(conflicts_with)────────────────────────────────────────────
    for node in by_id.values():
        cw = node.get("conflicts_with")
        if cw is None:
            continue
        nid = node.get("id")
        if node.get("kind") not in CLAIM_KINDS:
            errs.append(f"{nid}: 只有 claim 能带 conflicts_with,当前 kind={node.get('kind')!r}")
            continue
        if not isinstance(cw, list) or not cw:
            errs.append(f"{nid}: conflicts_with 必须是非空 list")
            continue
        deps = set(node.get("deps") or [])
        for other in cw:
            o = by_id.get(other)
            if other == nid:
                errs.append(f"{nid}: conflicts_with 不能指向自己")
            elif o is None:
                errs.append(f"{nid}: conflicts_with 指向不存在的节点 {other}")
            elif o.get("kind") not in CLAIM_KINDS:
                errs.append(f"{nid}: conflicts_with 只能指向 claim,{other} 是 {o.get('kind')}")
            elif other in deps:
                errs.append(f"{nid}: {other} 同时在 deps 和 conflicts_with 里 —— 不能既依据它又和它矛盾")
            elif (node.get("status") in CERTAIN_CLAIM_STATUSES
                  and o.get("status") in CERTAIN_CLAIM_STATUSES):
                errs.append(
                    f"{nid} 与 {other} 声明为互相冲突,却都是 {node.get('status')}/{o.get('status')} —— "
                    f"两条矛盾的断言不可能都站得住。先都降回 unverified,把两边的支持实验当作一正一反,"
                    f"按 LIFECYCLE §6b 的分支找出它们各自成立的条件;找到后通常是两边都收窄,冲突随之解除"
                )

    # ── 项目方言:provenance / by 词表 + 语义规则 ─────────────────────────────────
    prov_values = cfg.get("fact_provenance_values")
    if prov_values:
        allowed = set(prov_values)
        for node in by_id.values():
            if node.get("kind") == "fact" and node.get("provenance") not in allowed:
                errs.append(
                    f"{node.get('id')}: fact 的 provenance 必须 ∈ {sorted(allowed)},当前 {node.get('provenance')!r}"
                )
    by_values = cfg.get("decision_by_values")
    if by_values:
        allowed = set(by_values)
        for node in by_id.values():
            if node.get("kind") == "decision" and node.get("by") not in allowed:
                errs.append(
                    f"{node.get('id')}: decision 的 by 必须 ∈ {sorted(allowed)},当前 {node.get('by')!r}"
                )
    repro_provs = set(cfg.get("require_repro_for_provenance", []) or [])
    if repro_provs:
        for node in by_id.values():
            if node.get("kind") == "fact" and node.get("provenance") in repro_provs and not node.get("repro"):
                errs.append(f"{node.get('id')}: provenance={node.get('provenance')} 的 fact 必须有 repro")
    for rule in cfg.get("forbid_provenance_dep", []) or []:
        frm, to = rule.get("from"), rule.get("to")
        for node in by_id.values():
            if node.get("kind") == "fact" and node.get("provenance") == frm:
                for dep in node.get("deps", []) or []:
                    d = by_id.get(dep)
                    if d and d.get("provenance") == to:
                        errs.append(f"{node.get('id')}(provenance={frm})不该依赖 {dep}(provenance={to})")

    # ── derivation 词表(inference 子类型;不写=缺省 defeasible,故只校验写了的)──────
    deriv_values = cfg.get("inference_derivation_values")
    if deriv_values:
        allowed = set(deriv_values)
        for node in by_id.values():
            d = node.get("derivation")
            if node.get("kind") == "inference" and d is not None and d not in allowed:
                errs.append(
                    f"{node.get('id')}: inference 的 derivation 必须 ∈ {sorted(allowed)}(或不写=缺省),当前 {d!r}"
                )

    # ── verification:机器可复核的形式化验证(可选,纯增量)────────────────────────
    # 语义:这条 claim 的 status=verified 背后有**机器可重跑**的证明/模型检查,
    # 而不只是散文证据。method 是检查器种类(lean/coq/isabelle/tla+/…),
    # path+decl 指到具体位置。不写这个字段 = 老行为,一切照旧。
    #
    # 只做结构校验;「真去跑一遍」是 rg_verify.py 的事(校验器不该依赖工具链)。
    vm_values = cfg.get("verification_methods")
    for node in by_id.values():
        ver = node.get("verification")
        if ver is None:
            continue
        nid = node.get("id")
        if node.get("kind") not in CLAIM_KINDS:
            errs.append(f"{nid}: 只有 claim(fact/inference)能带 verification,当前 kind={node.get('kind')!r}")
            continue
        entries = ver if isinstance(ver, list) else [ver]
        if not entries:
            errs.append(f"{nid}: verification 为空——要么写具体条目,要么整个字段删掉")
            continue
        for i, ent in enumerate(entries):
            where = f"{nid}: verification[{i}]"
            if not isinstance(ent, dict):
                errs.append(f"{where} 必须是映射(method/path/decl…),当前 {type(ent).__name__}")
                continue
            method = ent.get("method")
            if not method or not isinstance(method, str):
                errs.append(f"{where} 缺 method(检查器种类,如 lean)")
                continue
            if vm_values and method not in set(vm_values):
                errs.append(f"{where} method 必须 ∈ {sorted(set(vm_values))},当前 {method!r}")
            if not ent.get("path"):
                errs.append(f"{where}(method={method})缺 path——证明文件在仓库中的相对路径")
            if method == "lean" and not ent.get("decl"):
                errs.append(f"{where}(method=lean)缺 decl——完全限定的声明名,如 Ns.thm")
            ea = ent.get("expect_axioms")
            if ea is not None and not (isinstance(ea, list) and all(isinstance(x, str) for x in ea)):
                errs.append(f"{where} expect_axioms 必须是字符串列表")
            # origin:这份证明**是谁写的**——形式化别人的成果时,「上游自带」和
            # 「本项目补证」的分量完全不同,不该在图上长得一样。
            og = ent.get("origin")
            if og is not None and og not in VERIFICATION_ORIGINS:
                errs.append(f"{where} origin 必须 ∈ {sorted(VERIFICATION_ORIGINS)}(或不写),当前 {og!r}")
            sr = ent.get("skip_run")
            if sr is not None and not isinstance(sr, str):
                errs.append(f"{where} skip_run 必须是字符串(写明本机为什么不跑),当前 {type(sr).__name__}")

    # ── 可执行引用:凡写成 `文件::名字`,那个文件与那个名字必须真实存在 ──────────
    # 动机:evidence / axiom_check 是**自由文本**,可以写下任何听着很硬的话 ——
    # 「另有 N 组全枚举数值对拍」这种句子,只要没人去核,就会一直挂在图上冒充证据。
    # (真实案例:两条这样的断言挂在刚从 axiom 升级为 proven 的节点上,
    #  而它们指称的检查根本不存在;当时的校验器只对拍定理名,完全挡不住。)
    #
    # 规则很窄,故而安全:**只**校验 `something::identifier` 这种明确的可执行引用形式。
    # 普通路径不查(可能指向外部仓库/尚未克隆的目录),纯散文更不查。
    # 换言之:你可以不写;一旦写成可执行形式,它就必须能被反查到。
    if repo_root is not None:
        for node in by_id.values():
            for field in ("evidence", "axiom_check", "repro"):
                for m in EXEC_REF_RE.finditer(str(node.get(field) or "")):
                    ref, name = m.group(1), m.group(2)
                    target = (repo_root / ref)
                    if not target.exists():
                        errs.append(f"{node.get('id')}: {field} 引用 {ref}::{name},但文件 {ref} 不存在")
                    elif not _defines_name(target, name):
                        errs.append(f"{node.get('id')}: {field} 引用 {ref}::{name},"
                                    f"但 {ref} 里找不到名为 {name} 的定义")

    # ── 反向指针目标一致性(answered_by / replaced_by / retracted_by)──────────────
    _DEAD = {"retracted", "inactive", "dropped"}
    for node in by_id.values():
        ab = node.get("answered_by")
        if ab and ab in by_id and by_id[ab].get("status") in _DEAD:
            errs.append(
                f"{node.get('id')}: answered_by 指向 {ab}(status={by_id[ab].get('status')!r},已失效)"
                "——答案倒了,question 应重开(→open)或改指有效答案(见 LIFECYCLE §3)"
            )
        for ptr in ("replaced_by", "retracted_by"):
            tgt = node.get(ptr)
            if tgt and tgt not in by_id:
                errs.append(f"{node.get('id')}: {ptr} 指向不存在的节点 {tgt}")

    # ── targets:decision/inference "瞄准"的 question(类型化正向指针,非 deps,不传播不确定性)──
    # 表达"立项就是为解决这个问题":R --targets--> Q。它不是依赖(deps 仍禁止依赖 question),
    # 是 answered_by 的规划期前身——将来 R 产出答案节点 N,Q 反手 answered_by: N 闭环。
    for node in by_id.values():
        tgts = node.get("targets")
        if tgts is None:
            continue
        if not isinstance(tgts, list):
            errs.append(f"{node.get('id')}: targets 必须是 list(指向 question 的 id 列表)")
            continue
        if node.get("kind") == "question":
            errs.append(f"{node.get('id')}: question 不得有 targets(问题不瞄准问题;它的答案用 answered_by 记)")
        for t in tgts:
            if t not in by_id:
                errs.append(f"{node.get('id')}: targets 指向不存在的节点 {t}")
            elif by_id[t].get("kind") != "question":
                errs.append(f"{node.get('id')}: targets 只能指向 question,{t} 是 {by_id[t].get('kind')}")

    # ── references:「我引用它」而非「我以它为前提」(非 deps,不传播不确定性)──────
    # 为什么需要这个指针:有一类节点是**在陈述论证的状态**,典型是「适用范围缺口:
    # 把这条界用到攻击上需要某条未证假设」。它**并不假设**那条假设成立 —— 恰恰相反,
    # 它断言那条没被证明。若把被点名者写进 deps,该节点就会继承对方的不确定性,
    # 于是「X 未被证明」这句话本身永远无法被标为已证 —— 荒谬,而且把**已知缺口**
    # 与**未知缺口**染成同一种灰,恰恰抹掉了图谱最该保留的区分。
    #
    # 实测撞见过一对孪生节点(「适用范围缺口一 / 二」),做同一件事,却因为
    # 「点名到的那条恰好是未证的」而一个 verified 一个 unverified。
    #
    # 口径与 targets 一致:是**类型化正向指针**,不是依赖;不受不确定性传播约束。
    # 差别只在指向什么 —— targets 指 question(瞄准要解决),references 指任意节点
    # (引用/讨论)。真正当前提用的,仍然必须走 deps。
    for node in by_id.values():
        refs = node.get("references")
        if refs is None:
            continue
        if not isinstance(refs, list):
            errs.append(f"{node.get('id')}: references 必须是 list(被引用节点的 id 列表)")
            continue
        for r in refs:
            if r not in by_id:
                errs.append(f"{node.get('id')}: references 指向不存在的节点 {r}")
            elif r == node.get("id"):
                errs.append(f"{node.get('id')}: references 不得指向自己")
            elif r in (node.get("deps") or []):
                errs.append(
                    f"{node.get('id')}: {r} 同时出现在 deps 与 references —— 二选一:"
                    f"当前提用就留 deps(继承其不确定性),只是引用就留 references"
                )

    # ── deductive 矛盾协议:演绎推论被撤、但其 claim 前提全 verified = 未消解矛盾 ──────
    for node in by_id.values():
        if (node.get("kind") == "inference" and node.get("status") == "retracted"
                and node.get("derivation") == "deductive"):
            claim_deps = [
                by_id[d] for d in (node.get("deps") or [])
                if d in by_id and by_id[d].get("kind") in CLAIM_KINDS
            ]
            if claim_deps and all(d.get("status") == "verified" for d in claim_deps):
                errs.append(
                    f"{node.get('id')}: deductive 推论被 retracted,但 claim 前提全部 verified = 逻辑矛盾未消解——"
                    "须三选一:撤某前提 / 补隐藏前提使前提不再全 verified / 改 derivation=defeasible(见 LIFECYCLE §6)"
                )

    # ── changelog ─────────────────────────────────────────────────────────────────
    changelog = data.get("changelog")
    if "changelog" not in data:
        errs.append("yaml 顶层必须有 changelog 段")
    elif not (isinstance(changelog, list) and changelog):
        errs.append("changelog 必须是非空 list")
    else:
        for entry in changelog:
            if not (isinstance(entry, dict) and "date" in entry and "change" in entry):
                errs.append(f"changelog 条目缺 date/change: {entry}")
                continue
            if not isinstance(entry["date"], str):
                errs.append(f"changelog date 必须是字符串(加引号),当前 {type(entry['date'])}")

    return errs


# ── 源码层检查:yaml.safe_load 会吃掉的两类静默错误 ────────────────────────────


class _DupKeyLoader(yaml.SafeLoader):
    """记录重复键,而不是像 safe_load 那样静默保留最后一个。

    动机(实测两次):节点里写了两个 `verification:`,前一个是真的、后一个是编辑残留的
    空键。`yaml.safe_load` 静默取最后一个 → 该字段变成 `None` → 节点在图上显示
    "已机器验证"、却从来没被 rg_verify 跑到过。整条链上没有任何一环会报错:
    yaml 合法、schema 合法(字段"存在")、验证器合法(没有条目就不跑)。
    只有在**解析这一层**才拦得住。
    """

    dup_keys: list[str] = []

    def construct_mapping(self, node, deep=False):  # noqa: ANN001, ANN201
        seen = set()
        for key_node, _ in node.value:
            try:
                key = self.construct_object(key_node, deep=deep)
            except Exception:  # noqa: BLE001
                continue
            if not isinstance(key, str):
                continue
            if key in seen:
                mark = key_node.start_mark
                _DupKeyLoader.dup_keys.append(f"{key} (第 {mark.line + 1} 行)")
            seen.add(key)
        return super().construct_mapping(node, deep=deep)


def load_graph(path: Path) -> tuple[Any, list[str]]:
    """读图谱 yaml,顺带做源码层检查。返回 (data, 源码层错误)。"""
    _DupKeyLoader.dup_keys = []
    data = yaml.load(path.read_text(encoding="utf-8"), Loader=_DupKeyLoader)  # noqa: S506
    errs = [f"yaml 里有重复键 `{k}` —— 后一个会静默覆盖前一个,删掉多余的那个"
            for k in _DupKeyLoader.dup_keys]
    errs.extend(_check_null_values(data))
    errs.extend(_check_control_chars(data))
    return data, errs


def _check_null_values(data: Any) -> list[str]:
    """键写了、值是空的。`verification:` 后面什么都不跟 = 该字段等于不存在。

    和重复键同源:两者都表现为"字段在,但内容没了",而下游只检查字段在不在。
    """
    errs: list[str] = []
    if not isinstance(data, dict):
        return errs

    def walk(obj: Any, nid: str, where: str) -> None:
        # 只在 nodes 里面递归 —— 顶层 config/review 里的空值可能是有意的,
        # 节点里的空值不可能是。
        if isinstance(obj, dict):
            for k, v in obj.items():
                if v is None:
                    errs.append(f"{nid}: 字段 `{where}{k}` 写了键却没有值 —— 要么补上内容,"
                                f"要么把这一行删掉(空键在下游等同于字段不存在)")
                else:
                    walk(v, nid, f"{where}{k}.")
        elif isinstance(obj, list):
            for i, v in enumerate(obj):
                walk(v, nid, f"{where}[{i}].")

    for node in data.get("nodes") or []:
        if isinstance(node, dict):
            walk(node, str(node.get("id", "?")), "")
    return errs


_CTRL_NAMES = {"\x07": r"\a", "\x08": r"\b", "\x0b": r"\v", "\x0c": r"\f",
               "\r": r"\r", "\x1b": r"\e", "\x00": r"\0"}


def _check_control_chars(data: Any) -> list[str]:
    """节点文本里混进了控制字符 —— 十有八九是 **YAML 双引号把反斜杠转义吃掉了**。

    起因是 statement 里开始写 LaTeX 公式。YAML 的双引号标量有自己的一套转义:
    `"$\\frac{a}{b}$"` 里的 `\\f` 会被解析成**换页符**,值变成 "$<FF>rac{a}{b}$";
    `\\t`→制表符、`\\v`/`\\b`/`\\e` 同理。文件看着一切正常,坏在解析之后:
    公式渲染不出来、字符串搜索也搜不到,而肉眼在 yaml 里根本看不出区别。

    所以这条检查放在**源码层**(load_graph),和重复键/空值键并列 —— 它们都属于
    "YAML 语法合法、但值已经不是你写的那个值了"。修法:LaTeX 一律用单引号或
    plain 标量包(见 docs/LATEX.md)。
    """
    errs: list[str] = []
    if not isinstance(data, dict):
        return errs

    def walk(obj: Any, nid: str, where: str) -> None:
        if isinstance(obj, str):
            bad = sorted({c for c in obj if ord(c) < 0x20 and c not in "\n\t"})
            if bad:
                shown = ", ".join(_CTRL_NAMES.get(c, f"\\x{ord(c):02x}") for c in bad)
                errs.append(
                    f"{nid}: 字段 `{where.rstrip('.')}` 里有控制字符({shown})——"
                    "多半是用双引号包了含反斜杠的文本(LaTeX 公式最常见),"
                    "YAML 把 `\\f`/`\\t` 这类当自己的转义吃掉了。改用单引号包"
                )
        elif isinstance(obj, dict):
            for k, v in obj.items():
                walk(v, nid, f"{where}{k}.")
        elif isinstance(obj, list):
            for i, v in enumerate(obj):
                walk(v, nid, f"{where}[{i}].")

    for node in data.get("nodes") or []:
        if isinstance(node, dict):
            walk(node, str(node.get("id", "?")), "")
    return errs


def _find_repo_root(yaml_path: Path) -> Path:
    """可执行引用按仓库根解析。约定 docs/reasoning-graph.yaml → 上一级即仓库根。"""
    d = yaml_path.resolve().parent
    for cand in [d, *d.parents]:
        if (cand / ".git").exists():
            return cand
    return d.parent if d.name == "docs" else d


def main() -> int:
    ap = argparse.ArgumentParser(description="推理图谱结构一致性校验(通用 + config 方言)")
    ap.add_argument("--yaml", type=Path, default=Path("docs/reasoning-graph.yaml"), help="推理图谱 yaml 路径")
    ap.add_argument("--repo-root", type=Path, default=None,
                    help="解析 `文件::名字` 可执行引用的根目录(默认自动探测)")
    ap.add_argument("--no-exec-refs", action="store_true",
                    help="跳过可执行引用校验(仓库不完整/只想查结构时用)")
    args = ap.parse_args()

    data, errs = load_graph(args.yaml)
    repo_root = None if args.no_exec_refs else (args.repo_root or _find_repo_root(args.yaml))
    errs += validate(data, repo_root)

    for e in errs:
        print(f"FAIL: {e}", file=sys.stderr)
    if errs:
        print(f"{len(errs)} 个一致性问题", file=sys.stderr)
        return 1
    print("推理图谱结构一致性 OK")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
