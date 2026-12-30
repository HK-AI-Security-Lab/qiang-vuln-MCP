#!/usr/bin/env python
"""推理图谱**LLM 深评**层——组装"评审包"喂给大模型做语义判断(区别于 rg_audit 的机械粗筛)。

**为什么要这层**:判"抽得好不好、粒度对不对、逻辑顺不顺"本质是**语义活**,正则判不了——
- 这个 fact 是基础事实还是 high-level 结论?(反事实测试:删掉我们的方案它还真吗)—— 要读懂内容
- 逻辑顺不顺、缺没缺前提?—— 要看懂推导
- 臃肿节点该拆成哪几个原子节点、deps 怎么连?—— 要理解 + 生成
- 两个节点是不是在说同一件事(换了说法)?—— 语义,不是 token 撞
rg_audit(机械检查)只能筛"可疑症状";这些判断必须 LLM。本脚本**不自己判**,它把待评审的节点 +
解析后的依赖(让模型看到前提到底说了啥)+ 判据(rubric)+ 要回答的问题,组装成一个**评审 prompt**
打印出来,你/agent 贴给任意能力足够的模型跑(可移植、不绑 API)。模型返回结构化 findings + 拆解建议,
你再据此改 yaml(改动本身走机械/人工)。

用法::
    python rg_review.py --yaml <path>                    # 全图评审包
    python rg_review.py --yaml <path> --domain login-perf   # 只评审一个 domain 子树
    python rg_review.py --yaml <path> --node F16          # 只评审某节点 + 它的依赖上下文
    python rg_review.py --yaml <path> --domain X > packet.md   # 存下来喂模型

增量复评(省 LLM 开销:只审 **dirty 节点 + 它们的上下游**)::
    python rg_review.py --yaml <path> --dirty              # 先看看这次脏了哪些、为什么脏
    python rg_review.py --yaml <path> --incremental        # 只吐需复审节点评审包
    python rg_review.py --yaml <path> --stamp 2026-07-15   # 复评完,盖戳(写旁车快照 + yaml review.last_reviewed)

**dirty 是算出来的,不是手工标的**:节点做规范化哈希,和上次盖戳时的快照一比,对不上就是 dirty
(新增 = 快照里根本没有)。之所以不在 yaml 里写 `dirty: true` 字段:① 记账字段混进知识源,以后每个
读图的人都要先分辨哪些字段是内容、哪些是流水;② 手工标的东西会忘 —— 忘了标就等于这个节点**悄悄
绕过了复评**,而复评是这套方法唯一的语义安全网。哈希算出来的东西没法忘。

复评面 = dirty + **传递下游** + **直接上游**,三者理由各不相同:
  · dirty 本身 —— 它变了,当然要判;
  · 传递下游(沿 deps 反向走到定点)—— 前提改了,依赖它的结论全部要重判;
  · 直接上游(dirty 节点的 deps,一跳)—— 判"这个新节点和它引的前提是不是在说同一件事"
    (语义重复 / 引错号 / 前提根本撑不住结论)。**上游只取一跳**:再往上是"前提的前提",
    它既没变、也不与新节点直接相邻,拉进来只会把包撑大。

越界专项(图谱 yaml 顶层有 `scope:` 块时可用)::
    python rg_review.py --yaml <path> --scope-audit        # 全图逐节点只问一句"还在范围内吗"

`scope:` 是这张图**自己声明的适用范围**(《范围访谈》产出,格式见 docs/SCHEMA.md)。有它的时候,
常规评审包会多出一节「越界审查」,让评审员对新增/变动节点判"落不落在范围内"。**越界不判 FAIL**——
越界的正确处置有两种(节点不该进 / 范围该扩),必须二选一,详见 SCOPE_RUBRIC。
范围块本身改了,受影响的是**全图每个节点的合法性**(但粒度/逻辑没变),所以走 `--scope-audit`
这个只问一条的廉价包,而不是把全图重新跑一遍 13 条判据——后者贵到会让人干脆不敢改范围。

分工:**脚本组装 + 保证判据严谨;模型做语义判断;改 yaml 走机械。** 三者各司其职。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import re
import sys
from pathlib import Path
from typing import Any

import yaml

# 节点哈希时排除的记账字段(本设计节点上目前没有,保险起见排除)
_HASH_EXCLUDE_FIELDS = {"reviewed"}

_REVIEW_BLOCK_RE = re.compile(r"^review:\n(?:[ \t].*\n?)*", re.MULTILINE)

RUBRIC = """\
## 评价判据(逐节点对照;pass/FAIL)
1. 单一断言:一个节点 = 一个可独立证伪/采信的最小命题。含 ①②③ 或 ≥2 个独立断言 = FAIL。
2. 类型纯度:fact(可复核的观察)/ inference(从 deps 推出)/ decision(选择,无真值)/ question(问题)。
   一句混两型 = FAIL。
3. **反事实测试(fact 够不够基础,最重要)**:把这个项目的方案/代码全换掉,这条还成立吗?
   成立 = 基础 fact(资产);只对"我们这次的系统/实验"成立 = 它其实是实测类 fact(measurement,须 repro)或 inference。
   —— 很多"fact"其实是"我们这次输了因为 X"的**结论**,不是基础事实。
4. 逻辑完整:inference 写成 P1 ∧ P2 → C,**每个前提都要有对应节点**。缺的隐藏前提 = 这次评审要产出的新节点。
5. 无前向引用:fact/inference 正文出现"解法见 Dx" = FAIL(依赖只许下游引上游)。
6. provenance 判对:声称永真/静态来源(如 doc/observation)却在讲实验数字 = 该归实测类 provenance(measurement)+repro。
7. 上下文无关:给没参与过会话的人读能懂吗?混了"本次/改了 6 版/我曾错判" = 历史该挪 evidence/changelog。
8. 无语义重复:两个节点用不同说法讲同一件事 = 第二处应改 dep 引用(token 不撞也算)。
9. 粒度:fact 抽到最原始可复用形态没?(被多个下游引用的基础 fact 才是好资产)
10. status 有据:verified 能指外部终态证据;decision 生命周期(active/inactive)对不对;retracted/inactive 有推翻它的 log/trace。
11. **中文地道**:statement / title / evidence 的措辞是不是自然中文?揪**生硬直译腔、自造术语、英式语序**——
    比如把 gate 直译成"软门/硬门"(中文该说"检查/校验/验收标准"),或"进行一个 X 的操作""基于以上"这类翻译体。
    读着别扭 / 不像中文母语者会写的 = FAIL,给出地道改法。
12. **散文点名 ≠ 依赖**:statement/evidence 里点了另一个节点的号("见 X""同 X""与 X 一起"),问两件事:
    (a) X 是不是**本节点成立所依赖的前提**?是就必须进 deps —— 只写在散文里,依赖在图上就不存在,
        查询和影响分析都照不到。(判据 4 管的是"前提根本没有对应节点";这条管的是"节点有、边没连"。)
    (b) **点的是不是那个节点**?引用错号很隐蔽:文字读着通顺,指向的却是另一条命题。
        把 X 的 statement 读一遍,确认说的确实是那回事。
    反过来,"另见 / 与之并列 / 反向见"这类纯交叉引用**不该**进 deps —— 别一律连边。
13. **形式化对不对得上(有「形式化实况」的节点必查,不得跳过)**:机器能验"这条证明成立",
    **验不了"证的是不是你写的那句话"** —— 那道缝只有人能看。这是整张图上最深、也最容易
    被放过的断链:检查器全绿、图上一片"已验证",而承重的那句自然语言可能根本没被证。
    逐条对着「形式化实况」里的**原文**问:
    (a) **命题是不是同一个**?被证的结论与 statement 说的是同一件事,还是**更弱**的一个变体?
        典型的偷换:证了特例(某个具体参数)却写成一般结论;证了"存在"却写成"唯一";
        证了单向却写成"当且仅当";证了某个改写后的等价形式,而等价性本身没被证。
    (b) **假设是不是多了**?定理签名里的每个前提,statement 里都交代了吗?
        多出来的假设 = statement 在**悄悄加强**结论,是这类缝里最常见的一种。
    (c) **量词和范围**对得上吗?"对所有 n"证成了"对 n = 某个具体值"?边界情形排除了没有?
    (d) 源码与内核类型**不一致**(同一条声明两处对不上)= 产物过时,直接报出来。
    对不上就 FAIL,并**明确写出**"证的其实是 X,而节点声称的是 Y"。
    实在判不了(需要领域知识)也要**说出来**,不要默认放过 —— 沉默在这一条上等价于背书。
"""

QUESTIONS = """\
## 对每个节点回答(只报有问题的,没问题的略过)
- **判定**:这个节点 OK,还是有问题?
- **问题**:命中上面哪几条判据?具体错在哪(引用它的 statement 片段)。
- **改法**:若该拆 → 给出拆成哪几个原子节点(每个:kind / statement 一句话 / deps),包括**逼出来的
  隐藏前提**新节点;若是结论伪装成 fact → 指出真实 kind + provenance;若语义重复 → 指出和谁重复、该引用谁;
  若 statement 啰嗦 → 给精简后的一句话。
- 别客气也别硬找:真没问题就说"OK"。重点抓"结论伪装成基础 fact""一节点多 claim""缺隐藏前提"。
"""


SCOPE_RUBRIC = """\
## 越界审查(本图声明过适用范围,这一节**必答**,与上面的判据分开输出)
逐个待评审节点问一句:**它落在上面那个范围里吗?**

越界**不判 FAIL** —— 越界的正确处置有两种,你必须**二选一并说明理由**:
  (A) **节点不该进这张图**:说明它该去哪儿(另一张图 / 实验日志 / 代码注释 / 直接删)。
  (B) **范围该扩**:说明该往 `in` 加哪一条;并且**必须回答**"扩完之后 `out` 那条线还站得住吗"——
      范围无限扩张等于没有范围,这一问就是拦它的。
判不准也要说出来,别默认放过:范围检查上的沉默等价于背书。

`boundary` 里的边界判例是**已经判过的先例**,照着判;要推翻某条先例就明写"我认为先例 N 判错了,因为…"。
`out` 比 `in` 更硬:命中 `out` 里任何一条 = 越界,不要用"但它和本图主题相关"绕过去。
"""


def load_scope(data: dict[str, Any]) -> dict[str, Any] | None:
    """读 yaml 顶层 `scope:` 块。没有 / 空 = None(越界审查整节跳过,不报错)。

    **缺范围不是错误**:老图谱、刚起步的图都还没跑过范围访谈,硬报错只会逼人写一句
    敷衍的范围糊弄过去 —— 那比没有更坏(它会让越界审查每次都全绿)。
    """
    s = data.get("scope")
    if not isinstance(s, dict):
        return None
    if not (s.get("question") or s.get("in") or s.get("out")):
        return None
    return s


def scope_hash(scope: dict[str, Any] | None) -> str:
    blob = json.dumps(scope or {}, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def _fmt_scope(scope: dict[str, Any]) -> str:
    """把范围块摊成评审员能照着判的文本。"""
    out = ["---", "# 本图的适用范围(项目在《范围访谈》里敲定的,是越界审查的唯一依据)"]
    if scope.get("question"):
        out.append(f"**这张图要回答的问题**:{scope['question']}")
    if scope.get("decided"):
        out.append(f"(敲定于 {scope['decided']})")
    for key, label in (("in", "范围内"), ("out", "**明确排除**(命中即越界)")):
        items = scope.get(key) or []
        if items:
            out.append(f"\n{label}:")
            out.extend(f"  - {x}" for x in items)
    bd = scope.get("boundary") or []
    if bd:
        out.append("\n边界判例(已判过的先例,照着判):")
        for i, b in enumerate(bd, 1):
            if isinstance(b, dict):
                out.append(f"  {i}. 「{b.get('case', '')}」→ **{b.get('verdict', '?')}**;{b.get('why', '')}")
            else:
                out.append(f"  {i}. {b}")
    if scope.get("note"):
        out.append(f"\n补充:{scope['note']}")
    return "\n".join(out)


def _scope_section(data: dict[str, Any]) -> str:
    """评审包里的范围一节。没声明范围就退化成一行说明,不占篇幅、也不假装审过。"""
    scope = load_scope(data)
    if not scope:
        return ("\n> 本图未声明 `scope:` 适用范围,**越界审查整节跳过**。"
                "(想启用:跑一次《范围访谈》,见 docs/SCOPE.md)")
    return "\n" + _fmt_scope(scope) + "\n\n" + SCOPE_RUBRIC


def _fmt_node_brief(node: dict[str, Any]) -> str:
    """越界专项用的压缩行:判"在不在范围内"只需要它在说什么,不需要 deps/证据/形式化实况。"""
    return (f"- {node.get('id')} [{node.get('kind')}/{node.get('domain', '-')}] "
            f"{node.get('title') or ''} :: {node.get('statement', '')}")


def build_scope_packet(data: dict[str, Any]) -> str:
    """越界专项包:全图节点,但**只问一条**。

    范围块一改,全图每个节点的**合法性**都要重判——可它们的粒度/逻辑/措辞并没有变。
    把 13 条判据全量重跑一遍是浪费,而且贵到会让人干脆不敢动范围块(范围就此冻死)。
    这个包每节点只有一行,只问越界。
    """
    scope = load_scope(data)
    if not scope:
        return "本图 yaml 顶层没有 `scope:` 块,无法做越界审查。先跑一次《范围访谈》(见 docs/SCOPE.md)。"
    nodes = data.get("nodes", []) or []
    body = "\n".join(_fmt_node_brief(n) for n in nodes)
    return f"""\
# 推理图谱越界专项审查({len(nodes)} 个节点)

你是知识工程专家。这张图**改过适用范围**,需要把已有节点对新范围重判一遍。
**只判越界这一件事** —— 粒度/逻辑/措辞本轮一律不管(那些走常规复评,节点没变就不必重判)。

{_fmt_scope(scope)}

{SCOPE_RUBRIC}
---
# 全部节点(一行一个)
{body}

---
# 输出
先给一句总评(这张图整体还贴着范围吗)。再**只列越界或存疑的节点**:
id → 越界在哪 → (A) 该移走/删掉,还是 (B) 范围该扩 → 理由。没问题的节点一概不必列。
最后单列一节:如果你选了若干个 (B),把它们合起来看 —— 这张图的范围是在**合理生长**,
还是在**失守**(什么都往里装)?这一问必须正面回答。
"""


def _fmt_facts(nid: str, facts: dict[str, Any] | None) -> list[str]:
    """把这个节点的形式化「实况」摊开给评审员看。

    **这是判据 13 唯一能被真正执行的前提。** 不给出被证的那条命题原文,评审员
    对着"这个节点挂了 lean/Foo.lean::bar"只能说"看起来合理" —— 那不是审查,
    是走过场。给了原文,他才能逐字比对"证的是不是图上写的那句话"。

    给两个视角:
      - `源码` 作者自己的写法,可读性最好,但可能与已构建的产物不同步;
      - `内核类型` 权威(就是被检查器接受的那个命题),但记号未还原,读着费劲。
    两者**不一致本身就是发现**(源码改了没重新构建),所以都留着。
    """
    entries = ((facts or {}).get("nodes") or {}).get(nid) or []
    if not entries:
        return []
    out = ["形式化实况(机器提取,用来核对『证的是不是上面那句话』):"]
    for e in entries:
        out.append(f"  · {e.get('decl')}   [{e.get('path')}]")
        if e.get("source"):
            for ln in str(e["source"]).splitlines():
                out.append(f"      源码 | {ln}")
        if e.get("kernel_type"):
            out.append(f"      内核类型 | {e['kernel_type']}")
    return out


def _fmt_node(node: dict[str, Any], by_id: dict[str, dict[str, Any]],
              facts: dict[str, Any] | None = None, role: str | None = None) -> str:
    lines = [
        f"### {node.get('id')}" + (f"  [{role}]" if role else "")
        + f"  (kind={node.get('kind')}, status={node.get('status')}"
        + (f", provenance={node['provenance']}" if node.get("provenance") else "")
        + (f", by={node['by']}" if node.get("by") else "")
        + ")",
        f"title: {node.get('title', '')}",
        f"statement: {node.get('statement', '')}",
    ]
    deps = node.get("deps") or []
    if deps:
        lines.append("deps(解析出前提说了啥,供你判逻辑是否成立/前提是否齐全):")
        for d in deps:
            dn = by_id.get(d)
            if dn:
                lines.append(f"  - {d} [{dn.get('kind')}]: {dn.get('statement', '')}")
            else:
                lines.append(f"  - {d} (悬空,不存在)")
    else:
        lines.append("deps: [] (根节点)")
    if node.get("evidence"):
        lines.append(f"evidence: {node.get('evidence')}")
    lines.extend(_fmt_facts(str(node.get("id")), facts))
    return "\n".join(lines)


def load_facts(yaml_path: Path | None) -> dict[str, Any] | None:
    """读同名旁车 `<图谱名>.facts.json`(rg_verify --facts-out 生成)。没有就 None。

    评审包不该依赖证明器 —— 没装的人也要能出包,只是少了判据 13 的原文。
    """
    if yaml_path is None:
        return None
    p = yaml_path.with_name(yaml_path.stem + ".facts.json")
    if not p.exists():
        return None
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def _audit_block(data: dict[str, Any], sel: list[dict[str, Any]],
                 facts: dict[str, Any] | None = None) -> str:
    """把 rg_audit 对这批节点的机械告警塞进评审包。

    分工是"机械先筛、LLM 再判"(见 SKILL.md),但评审包原来只给节点原文 ——
    于是每次复评都在让模型**重新推导**机械脚本早就算出来的东西,既费 token 又不稳。
    实测的具体损失:「散文点名了某节点却没写进 deps」这类缺边,rg_audit 抓得到,
    而评审包里没有它,人眼先发现了两次。

    这些是**线索不是判决** —— rg_audit 是低假阳粗筛,仍有假阳(纯交叉引用会被报),
    所以措辞上明确交给模型判。
    """
    try:
        import rg_audit
    except Exception:  # noqa: BLE001  —— 拿不到就退化成原来的行为,别让评审跑不了
        return ""
    ids = {n["id"] for n in sel}
    try:
        warns = [w for w in rg_audit.audit(data, facts) if w.node_id in ids]
    except Exception:  # noqa: BLE001
        return ""
    if not warns:
        return ("\n---\n# 机械粗筛(rg_audit)\n"
                "对这批节点无告警。**这不等于没问题** —— 机械检查照不到语义,"
                "上面的判据仍要逐条过。\n")
    lines = "\n".join(f"- {w.render()}" for w in warns)
    return (f"\n---\n# 机械粗筛(rg_audit)已标出的可疑点({len(warns)} 条)\n"
            "先看这些:它们是**线索不是判决**,rg_audit 有假阳(比如判据 12 的纯交叉引用会被报出来)。\n"
            "请逐条判定「是真问题还是假阳」并给改法;然后再按判据做你自己的语义评审 ——\n"
            "机械检查照不到的(结论伪装成 fact、缺隐藏前提、语义重复)才是你的主战场。\n\n"
            f"{lines}\n")


def build_packet(data: dict[str, Any], domain: str | None, node_id: str | None,
                 facts: dict[str, Any] | None = None) -> str:
    nodes = data.get("nodes", []) or []
    by_id = {n["id"]: n for n in nodes}

    if node_id:
        target = by_id.get(node_id)
        if not target:
            raise SystemExit(f"节点 {node_id} 不存在")
        # 该节点 + 它的直接依赖 + 直接依赖它的(上下文)
        ctx_ids = {node_id} | set(target.get("deps") or [])
        ctx_ids |= {n["id"] for n in nodes if node_id in (n.get("deps") or [])}
        sel = [n for n in nodes if n["id"] in ctx_ids]
        scope = f"节点 {node_id} 及其依赖上下文"
    elif domain:
        sel = [n for n in nodes if n.get("domain") == domain]
        scope = f"domain = {domain}({len(sel)} 个节点)"
    else:
        sel = nodes
        scope = f"全图({len(sel)} 个节点)"

    body = "\n\n".join(_fmt_node(n, by_id, facts) for n in sel)
    return f"""\
# 推理图谱质量评审(LLM 深评)

你是知识工程专家。下面是一个推理图谱的 {scope}。请**逐节点**按判据做**语义**评审——重点判机械脚本
判不了的:①这个 fact 是基础事实还是伪装成 fact 的结论(反事实测试)②逻辑顺不顺、缺没缺隐藏前提
③臃肿节点该怎么拆成原子节点 ④有没有语义重复。你的目标是让这张图**更原子、逻辑更显式、更可复用**。

{RUBRIC}
{QUESTIONS}
{_scope_section(data)}

{_audit_block(data, sel, facts)}
---
# 待评审节点
{body}

---
# 输出
先给一句总评(这批节点整体提炼质量怎样、最普遍的病是什么),再逐个列**有问题的**节点(id → 问题 →
具体改法/拆解建议)。拆解建议要具体到可以直接照着改 yaml。
"""


# ─────────────────────────────────────────────────────────────────────────────
# 增量复评:旁车哈希缓存 + needs 集计算(传递下游传播)+ yaml 头 review: 水位
# ─────────────────────────────────────────────────────────────────────────────


def _node_hash(node: dict[str, Any]) -> str:
    """规范化哈希:排除记账字段,sort_keys 保证字段顺序无关。"""
    clean = {k: v for k, v in node.items() if k not in _HASH_EXCLUDE_FIELDS}
    blob = json.dumps(clean, sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(blob.encode("utf-8")).hexdigest()


def sidecar_path(yaml_path: Path) -> Path:
    return yaml_path.parent / f".{yaml_path.stem}.review.json"


def load_sidecar(path: Path) -> dict[str, Any] | None:
    if not path.exists():
        return None
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except Exception:
        return None


def current_hashes(nodes: list[dict[str, Any]]) -> dict[str, str]:
    return {n["id"]: _node_hash(n) for n in nodes if n.get("id")}


def current_stamps(nodes: list[dict[str, Any]]) -> dict[str, dict[str, Any]]:
    """旁车里每节点存的快照:哈希 + 当时的 status。

    多存一个 status 是为了下次能说出"F7 的 status 从 unverified 变成了 verified",
    而不只是"F7 变了" —— status 变动正是判据 10(status 有据)要盯的那一类,
    在评审包里点名它,比让评审员自己去猜哪个字段动了有用得多。
    """
    return {n["id"]: {"h": _node_hash(n), "s": n.get("status")}
            for n in nodes if n.get("id")}


def _prev_entry(prev: dict[str, Any], nid: str) -> tuple[str | None, Any]:
    """兼容两代旁车:老格式 {id: "<sha256>"},新格式 {id: {"h":…, "s":…}}。

    老旁车不该被当成"全图都变了" —— 那会在升级当天平白炸出一个全量复评。
    """
    e = prev.get(nid)
    if e is None:
        return None, None
    if isinstance(e, str):
        return e, None
    return e.get("h"), e.get("s")


def compute_dirty(nodes: list[dict[str, Any]],
                  sidecar: dict[str, Any] | None) -> dict[str, str]:
    """dirty 集:id → **为什么脏**(给评审员看的一句话)。旁车缺失 = 全体首次入册。"""
    prev: dict[str, Any] = (sidecar or {}).get("nodes") or {}
    dirty: dict[str, str] = {}
    for n in nodes:
        nid = n.get("id")
        if not nid:
            continue
        ph, ps = _prev_entry(prev, nid)
        if ph is None:
            dirty[nid] = "首次入册" if sidecar is None else "新增"
        elif ph != _node_hash(n):
            cur_s = n.get("status")
            dirty[nid] = (f"status 改:{ps} → {cur_s}"
                          if ps is not None and ps != cur_s else "内容改")
    return dirty


def _dependents_map(nodes: list[dict[str, Any]]) -> dict[str, list[str]]:
    """反向依赖图:id -> 依赖它的节点 id 列表(即"下游")。"""
    ids = {n["id"] for n in nodes if n.get("id")}
    dependents: dict[str, list[str]] = {nid: [] for nid in ids}
    for n in nodes:
        for dep in n.get("deps") or []:
            if dep in dependents:
                dependents[dep].append(n["id"])
    return dependents


def classify_needs(nodes: list[dict[str, Any]],
                   sidecar: dict[str, Any] | None) -> dict[str, str]:
    """id → 这个节点凭什么进本次复评:dirty 原因 / "传递下游" / "直接上游"。

    优先级 dirty > 下游 > 上游(一个节点可能同时符合多条,报最强的那条)。
    """
    dirty = compute_dirty(nodes, sidecar)
    role: dict[str, str] = dict(dirty)

    # 传递下游:改了前提,依赖它的结论全部重判 —— 迭代到定点
    dependents = _dependents_map(nodes)
    frontier = list(dirty)
    seen = set(dirty)
    while frontier:
        nid = frontier.pop()
        for dep_id in dependents.get(nid, []):
            if dep_id not in seen:
                seen.add(dep_id)
                role.setdefault(dep_id, "传递下游")
                frontier.append(dep_id)

    # 直接上游:只取 dirty 节点的 deps 一跳 —— 判"新节点和它引的前提是不是一回事"
    ids = {n["id"] for n in nodes if n.get("id")}
    by_id = {n["id"]: n for n in nodes if n.get("id")}
    for nid in dirty:
        for dep in by_id.get(nid, {}).get("deps") or []:
            if dep in ids:
                role.setdefault(dep, "直接上游")
    return role


def compute_needs(nodes: list[dict[str, Any]], sidecar: dict[str, Any] | None) -> set[str]:
    """需复审集 = dirty + 传递下游 + 直接上游(理由见模块 docstring)。"""
    return set(classify_needs(nodes, sidecar))


def build_incremental_packet(
    data: dict[str, Any],
    yaml_path: Path,
    domain: str | None,
    node_id: str | None,
    facts: dict[str, Any] | None = None,
) -> str:
    nodes = data.get("nodes", []) or []
    by_id = {n["id"]: n for n in nodes}
    sidecar = load_sidecar(sidecar_path(yaml_path))
    last_reviewed = (sidecar or {}).get("last_reviewed") or "从未"

    role = classify_needs(nodes, sidecar)
    needs = set(role)
    n_dirty = sum(1 for v in role.values() if v not in ("传递下游", "直接上游"))
    total = len(nodes)
    banner = (f"# 上次复评:{last_reviewed},本次 dirty {n_dirty} 个,"
              f"连上下游共 {len(needs)}/{total} 个节点进复评")

    if not needs:
        return f"{banner}\n\n无增量,全部已审(截至 {last_reviewed})"

    sel_ids = needs
    if node_id:
        sel_ids = {nid for nid in sel_ids if nid == node_id}
    elif domain:
        sel_ids = {nid for nid in sel_ids if by_id.get(nid, {}).get("domain") == domain}

    if not sel_ids:
        return f"{banner}\n\n本次增量节点均不在指定范围内(--domain/--node 过滤后为空)"

    sel = [n for n in nodes if n["id"] in sel_ids]
    body = "\n\n".join(_fmt_node(n, by_id, facts, role.get(n["id"])) for n in sel)
    scope = f"增量复评({len(sel)} 个节点;上次复评 {last_reviewed})"
    return f"""\
{banner}

# 推理图谱质量评审(LLM 深评,增量模式)

你是知识工程专家。下面是一个推理图谱的 {scope},**不代表全图**。每个节点的标题后面标了它
凭什么进这一轮:

- `[新增]` / `[内容改]` / `[status 改:… → …]` —— 这就是 **dirty 节点**,本轮的主角,
  **逐条对着判据全面评审**。
- `[传递下游]` —— 它自己没变,但它**依赖的前提变了**。只判一件事:前提改成这样之后,
  **它的结论还站得住吗**?站不住就该改 status(被证伪的标 retracted)或改写。
- `[直接上游]` —— 它是某个 dirty 节点引用的前提,自己没变。只判两件事:
  ① dirty 节点和它**是不是在说同一件事**(语义重复,该引用而不是复述);
  ② 它**撑不撑得起**那个结论(前提够不够,有没有引错号)。
  不必重判它自身的措辞粒度 —— 它上一轮已经审过了。

deps 上下文里列出的其它节点只是供你判断逻辑,不必对它们下判定。

{RUBRIC}
{QUESTIONS}
{_scope_section(data)}

{_audit_block(data, sel, facts)}
---
# 待评审节点(增量)
{body}

---
# 输出
先给一句总评,再逐个列**有问题的**节点(id → 问题 → 具体改法/拆解建议)。拆解建议要具体到可以直接照着改 yaml。
"""


def _upsert_review_block(text: str, date: str, note: str | None = None) -> str:
    """非破坏性地在 yaml 文本里插入/更新顶层 review: 块。绝不整文件回写。"""
    existing_note = note
    m = _REVIEW_BLOCK_RE.search(text)
    if m and existing_note is None:
        try:
            parsed = yaml.safe_load(m.group(0)) or {}
            existing_note = (parsed.get("review") or {}).get("note")
        except Exception:
            existing_note = None

    lines = ["review:", f'  last_reviewed: "{date}"']
    if existing_note:
        note_line = yaml.safe_dump({"note": existing_note}, allow_unicode=True).strip()
        lines.append(f"  {note_line}")
    block = "\n".join(lines) + "\n"

    if m:
        return text[: m.start()] + block + text[m.end() :]

    # 没有既有 review: 块 → 插到文件最前面(跳过开头注释行/空行,插在第一个真正的顶层 key 之前)
    pos = 0
    for line in text.splitlines(keepends=True):
        stripped = line.strip()
        if stripped == "" or stripped.startswith("#"):
            pos += len(line)
            continue
        break
    return text[:pos] + block + "\n" + text[pos:]


def stamp_review(yaml_path: Path, date: str) -> tuple[int, dict[str, Any]]:
    """审完盖戳:重算全量哈希写旁车 + 非破坏性更新 yaml 头 review.last_reviewed。

    自校验:新 yaml 文本必须能被 yaml.safe_load 解析、node 数不变,校验不过绝不落盘。
    """
    text = yaml_path.read_text(encoding="utf-8")
    data = yaml.safe_load(text)
    nodes = data.get("nodes", []) or []
    hashes = current_stamps(nodes)

    new_text = _upsert_review_block(text, date)

    # 自校验:先在内存里验证,过了才落盘(绝不留下半破坏文件)
    reparsed = yaml.safe_load(new_text)
    new_nodes = reparsed.get("nodes", []) or []
    if len(new_nodes) != len(nodes):
        raise RuntimeError(
            f"review: 块写入自校验失败:node 数从 {len(nodes)} 变成 {len(new_nodes)},已中止、未落盘"
        )
    if reparsed.get("review", {}).get("last_reviewed") != date:
        raise RuntimeError("review: 块写入自校验失败:last_reviewed 未生效,已中止、未落盘")

    yaml_path.write_text(new_text, encoding="utf-8")

    # 范围哈希一并盖戳:下次跑评审时对不上,就知道范围块动过、该跑 --scope-audit 了。
    sidecar_data = {"last_reviewed": date, "scope": scope_hash(load_scope(data)), "nodes": hashes}
    sidecar_path(yaml_path).write_text(
        json.dumps(sidecar_data, ensure_ascii=False, indent=2) + "\n", encoding="utf-8"
    )
    return len(hashes), sidecar_data


def main() -> int:
    ap = argparse.ArgumentParser(description="组装推理图谱 LLM 深评包 / 管理增量复评水位")
    ap.add_argument("--yaml", type=Path, default=Path("docs/reasoning-graph.yaml"))
    ap.add_argument("--domain", help="只评审这个 domain 子树")
    ap.add_argument("--node", help="只评审这个节点 + 它的依赖上下文")
    ap.add_argument(
        "--incremental",
        action="store_true",
        help="只输出需复审的节点评审包(上次盖戳后哈希变动的节点 + 其传递下游)",
    )
    ap.add_argument(
        "--stamp",
        metavar="DATE",
        help="盖复评戳(写旁车全量哈希 + 范围哈希 + 更新 yaml 头 review.last_reviewed),不组装评审包",
    )
    ap.add_argument(
        "--scope-audit",
        action="store_true",
        help="越界专项包:全图节点各一行,只问「还在 scope 范围内吗」(范围块改过之后跑)",
    )
    ap.add_argument(
        "--dirty",
        action="store_true",
        help="只列 dirty 节点(及各自变脏的原因)+ 被牵连的上下游,不组装评审包",
    )
    args = ap.parse_args()

    try:  # Windows 控制台默认 GBK,输出含 emoji/生僻字会炸;强制 UTF-8
        sys.stdout.reconfigure(encoding="utf-8")  # type: ignore[union-attr]
    except Exception:
        pass

    if args.stamp:
        n, sidecar_data = stamp_review(args.yaml, args.stamp)
        print(f"盖戳 {n} 个节点,last_reviewed={sidecar_data['last_reviewed']}")
        return 0

    data = yaml.safe_load(args.yaml.read_text(encoding="utf-8"))

    if args.scope_audit:
        print(build_scope_packet(data))
        return 0

    if args.dirty:
        nodes = data.get("nodes", []) or []
        side = load_sidecar(sidecar_path(args.yaml))
        role = classify_needs(nodes, side)
        order = {"直接上游": 2, "传递下游": 1}
        rows = sorted(role.items(), key=lambda kv: (order.get(kv[1], 0), kv[0]))
        n_dirty = sum(1 for v in role.values() if v not in ("传递下游", "直接上游"))
        print(f"上次复评:{(side or {}).get('last_reviewed') or '从未'}  |  "
              f"dirty {n_dirty} 个,连上下游共 {len(role)}/{len(nodes)} 个进复评")
        for nid, why in rows:
            print(f"  {nid:<8} {why}")
        if not rows:
            print("  (无 dirty,全部已审)")
        return 0

    # 范围块动过没?动过就提醒去跑专项包 —— 走 stderr,不污染重定向到文件的评审包。
    _side = load_sidecar(sidecar_path(args.yaml))
    if _side is not None and "scope" in _side:
        if _side["scope"] != scope_hash(load_scope(data)):
            print("[注意] `scope:` 范围块自上次盖戳后已改动 —— 老节点的合法性需要对新范围重判一遍,"
                  "请另跑 `--scope-audit`(这个常规包只覆盖变动节点)。", file=sys.stderr)

    if args.incremental:
        print(build_incremental_packet(data, args.yaml, args.domain, args.node,
                                   load_facts(args.yaml)))
        return 0

    print(build_packet(data, args.domain, args.node, load_facts(args.yaml)))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
