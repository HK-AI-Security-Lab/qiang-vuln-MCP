#!/usr/bin/env python
"""推理图谱质量检查(软 lint,独立可执行,不依赖 pytest)。格式见docs/SCHEMA.md,rubric 判据见 docs/MODELING.md
「12 条自评 rubric」。

**rg_audit 是软质量检查**(区别于 rg_validate 的硬结构校验):rg_validate 查"结构对不对"(DAG/字段/
传播),红=违规必修。rg_audit 查"提炼得好不好"——启发式,报 WARN(可能有问题、供人复核),不是绝对
错。很多 rubric 项需要人判断(比如"这条 fact 够不够基础"没法纯机械判定),本脚本只做**能机械判定**
的那些,把疑似节点标出来让人复核。

**设计原则(2026-07-14 独立评审后剪枝)**:audit 只做"机械能判准、且 LLM 深评照不到"的检查——
**跨节点 / changelog / 全图统计**这类结构性一致性,以及**低假阳、直击本 skill 核心命题**(推理住在
边里、provenance 不走私)的逐节点检查。**不做"模仿 LLM 干逐节点风格判断"的启发式**(长度代理、
token 重复放大、句读计数)——那些既做不好(假阳)、又和 rg_review 的语义深评重叠,已删。

覆盖的启发式检查(节点级):
  1. 多断言(rubric #1)         —— **仅枚举标记**(①②③ / "分别是" / "N 组")= 疑似多断言;
                                    句读计数分支已删(规范单断言带从句就误报,假阳高)
  2. 箭头测试(rubric #2)       —— fact 藏推理链;inference 塞多步推导(>=2 个箭头)
  3. 前向引用(rubric #5)       —— fact/inference 正文里"见 Dx/解:Dx/→D"这类指向下游节点的引用
  4. provenance 走私(rubric #6)—— 声称永真来源的 fact,statement/evidence 里混了实验痕迹
  5. 上下文叙事(rubric #8)     —— statement 混了会话历史("本次/这次/改了 N 版/我曾...")
  6. title 问句                 —— 非 question 节点 title 写成问句
  7. 实验节点缺 log             —— measurement fact / retracted / inactive 的 evidence 未指向 log/trace
  8. 回声式 verified            —— defeasible 判断标 verified 但 evidence 无独立实验 log(只引前提=回声);deductive 豁免
跨节点 / 整图级:
  9. 重复陈述(rubric #12)      —— 跨节点重复的 4+ 位数字/引用短语(**每组只报一条**,不逐节点放大)
 10. 僵尸检测                   —— changelog 说回退了但 status 还 active(真理源与历史分裂,皇冠明珠)
 11. deductive 待收割(提示)   —— deductive 推论 unverified 但 deps 已全部确定(proven/verified),
                                    复核推导即可 verified(机会,非错)。**必须认 proven** —— 早先只比对
                                    == "verified",于是依赖全是机器证明的推论永远不被提示,依赖越强越沉默
 12. 可废止却记成证明         —— derivation=defeasible 配 basis=paper-proof/machine-proof/third-party-formal,
                                    二者矛盾:可废止正因为它没有证明
 13. fact 依赖推论             —— fact 把 inference 列进 deps:真假由图内推导决定就不是 fact。
                                    fact→fact 不报(定义链两端都由图外决定)

整图级统计(--stats,默认附在末尾):
  - 实测类 fact 带 repro 的比例
  - statement 平均/最长长度
  - 每个 kind 的节点数
  - 被 >=2 个下游引用的 fact 占比(fact 复用率,代理"抽得够不够基础")

用法::

    python rg_audit.py --yaml <path/to/reasoning-graph.yaml>
    python rg_audit.py --yaml <path> --strict     # 有 WARN 时退出码非 0(默认软检查恒 0)
    python rg_audit.py --yaml <path> --stats-only  # 只打印整图统计,跳过逐节点 WARN
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path
from typing import Any

import yaml

# ── 通用骨架认知,kind 词表(question 是 SCHEMA 新词,open 是部分项目仍在用的旧词,都当"无真值")──
CLAIM_KINDS = {"fact", "inference"}
# 确定类 status:proven(机器证明)比 verified(经验证据)更强,两者都算「站得住」。
# 只比对 == "verified" 会让依赖全是机器证明的推论永远不被提示 —— 依赖越强越沉默。
CERTAIN_CLAIM_STATUSES = {"proven", "verified"}
# 「软」的 claim 状态:未证、已撤销、条件成立。与 rg_validate.UNCERTAIN_CLAIM_STATUSES 同口径 ——
# 两个脚本对同一张图必须给同一个判断,口径分家过一次就够了(见 docs/TODO.md B)。
UNCERTAIN_CLAIM_STATUSES = {"unverified", "retracted", "conditional"}
NO_TRUTH_KINDS = {"decision", "question", "open"}
# provenance 词表是各项目自定的方言(见 docs/SCHEMA.md),脚本不硬编码具体名字——凡是名字里含
# "实验类"信号词(measur/empiric/experiment/test/实测)的 provenance 当"实验来源"(OK 出现
# 实验痕迹);其余一律当"静态/永真来源",出现实验痕迹才报走私。见 check_provenance_smuggling。
_EXPERIMENTAL_PROVENANCE_NAME_RE = re.compile(
    r"measur|empiric|experiment|test|实测", re.IGNORECASE
)

# ── 各类正则 ──────────────────────────────────────────────────────────────────
_ENUM_MARK_RE = re.compile(
    r"[①②③④⑤⑥⑦⑧⑨⑩]|(?<!\d)\d\)|(?<!\d)\d、|三组|几点|分别是|\d+\s*组|\d+\s*版"
)
_ARROW_CHAR_RE = re.compile(r"→|->")
_FACT_ARROW_TRIGGER_RE = re.compile(
    r"→|->|所以|因此|(?<![缘无事])故(?![障事障])|修法|解法|见\s*[A-Z]{1,2}\d+"
)
_FORWARD_REF_RE = re.compile(r"(?:见|解[:：])\s*[A-Z]{1,2}\d+|→\s*[A-Z]{1,2}\d+")
# 数字/日期只在 statement 里扫(evidence 天然会记"哪天验的"——这是正常元数据不是走私信号,
# 扫 evidence 里的日期/行号数字噪音极大,见开发时 8/10 假阳性的实测)。日期本身要排除在
# digit-run 之外(不然 "2026-07-12" 的 "2026" 会被 \d{4,} 误命中)。
_DIGIT_RUN_RE = re.compile(r"(?<!:)\b\d{4,}\b(?!-\d{2}-\d{2})")
_DATE_RE = re.compile(r"\d{4}-\d{2}-\d{2}")
# 实验用词要求是明确的性能/指标术语,不能是裸字(避免中文无天然词边界导致的误命中)。
_EXPERIMENT_WORD_RE = re.compile(
    r"P\d{2,3}\b|\bms\b|命中率|延迟|吞吐|QPS|\blatency\b|\bbenchmark\b|实测|测得",
    re.IGNORECASE,
)
_NARRATIVE_RE = re.compile(
    r"本次|这次|改了\s*\d*\s*版|我曾|曾错判|错判|会话|revert\s*后|迭代|我犯的错|望文生义|被用户质疑|复盘|反向审查"
)
_QUOTED_PHRASE_RE = re.compile(r"`([^`]{2,40})`|「([^」]{2,40})」|“([^”]{2,40})”")


class Warn:
    __slots__ = ("node_id", "category", "message", "snippet")

    def __init__(self, node_id: str, category: str, message: str, snippet: str = "") -> None:
        self.node_id = node_id
        self.category = category
        self.message = message
        self.snippet = snippet

    def render(self) -> str:
        snip = f" | 片段: {self.snippet}" if self.snippet else ""
        return f"WARN [{self.node_id}] {self.category}: {self.message}{snip}"


def _snippet(text: str, m: re.Match[str] | None, radius: int = 24) -> str:
    if m is None:
        return text[: radius * 2].strip()
    start = max(0, m.start() - radius)
    end = min(len(text), m.end() + radius)
    prefix = "…" if start > 0 else ""
    suffix = "…" if end < len(text) else ""
    return f"{prefix}{text[start:end].strip()}{suffix}"


_TEX_SEG_RE = re.compile(r"(?<!\\)\$\$(.+?)(?<!\\)\$\$|(?<!\\)\$(.+?)(?<!\\)\$", re.S)
_TEX_CMD_RE = re.compile(r"\\[a-zA-Z]+\s*|\\.|[{}]")


def _strip_tex(text: str) -> str:
    """把 `$…$` / `$$…$$` 压成"渲染后大约多长"的纯文本(只给长度统计用,不求好看)。

    `\\frac{a}{b}` 这类命令在屏幕上根本不占位,数它们等于把"写了公式"当成"写得啰嗦"。
    这里的口径:命令和花括号一律丢掉,只留下真正会显示出来的字符。
    """
    def _one(m: re.Match[str]) -> str:
        return _TEX_CMD_RE.sub("", m.group(1) or m.group(2) or "")

    return _TEX_SEG_RE.sub(_one, text).replace("\\$", "$")


def _nodes_by_id(data: dict[str, Any]) -> dict[str, dict[str, Any]]:
    by_id: dict[str, dict[str, Any]] = {}
    for node in data.get("nodes", []) or []:
        nid = node.get("id")
        if nid:
            by_id[nid] = node
    return by_id


# ── 节点级检查 ──────────────────────────────────────────────────────────────


def check_multi_claim(node: dict[str, Any]) -> list[Warn]:
    """rubric #1:单一断言。**仅**枚举标记(①②③ / "分别是" / "N 组")= 疑似多 claim。

    句读计数分支已删(2026-07-14 剪枝):"≥2 个句读"对规范单断言带从句大量误报(假阳高),
    真正的"一句塞多个断言"靠 rg_review 的语义深评判——机械只保留低假阳的枚举标记信号。
    """
    nid, stmt = node.get("id"), node.get("statement") or ""
    m = _ENUM_MARK_RE.search(stmt)
    if m:
        return [Warn(nid, "多断言(原子性)", "含枚举标记,疑似塞了多个断言,违反原子性", _snippet(stmt, m))]
    return []


def check_verification_fanout(node: dict[str, Any]) -> list[Warn]:
    """rubric #1 的**旁证信号**:一个节点挂了太多条形式化证明,往往说明它不原子。

    为什么这个信号有用:`verification` 是为"可机器重跑"加的,但它顺带暴露了粒度 ——
    一条命题若真是单一断言,通常一两条定理就撑住了;要三四条才撑得住,多半是
    **几个断言被塞进了同一个节点**,只是文字上没留下 ①②③ 那样的枚举标记
    (check_multi_claim 因此照不到)。

    实践佐证:某项目里本检查报出的节点,与一次**独立的 LLM 语义复评**各自点名的
    "该拆"节点完全重合 —— 两个互不相干的信号指向同一批节点。

    阈值取 3:2 条极常见且多半正当(同一命题的分情形、或逐点式+函数式两种写法),
    3 条起才值得看一眼。**这是 WARN 不是错** —— 分情形证明天然会多条。
    """
    nid = node.get("id")
    ver = node.get("verification")
    if not ver:
        return []
    entries = ver if isinstance(ver, list) else [ver]
    if len(entries) < 3:
        return []
    decls = [str(e.get("decl") or e.get("path") or "?") for e in entries if isinstance(e, dict)]
    return [Warn(nid, "多断言(原子性·证明数)",
                 f"挂了 {len(entries)} 条形式化证明({', '.join(d.split('.')[-1] for d in decls)})"
                 f"——若它们各自撑的是不同断言,该拆成多个节点;分情形证明则属正常")]


def check_arrow_test(node: dict[str, Any]) -> list[Warn]:
    """rubric #2:箭头测试。fact 藏推理链;inference 塞 >=2 步推导。"""
    nid, kind, stmt = node.get("id"), node.get("kind"), node.get("statement") or ""
    warns: list[Warn] = []
    if kind == "fact":
        m = _FACT_ARROW_TRIGGER_RE.search(stmt)
        if m:
            warns.append(
                Warn(
                    nid,
                    "箭头测试(fact)",
                    "fact 藏了推理链/前向引用,推理该拆成边,不该写进 fact 正文",
                    _snippet(stmt, m),
                )
            )
    elif kind == "inference":
        arrows = _ARROW_CHAR_RE.findall(stmt)
        if len(arrows) >= 2:
            m = _ARROW_CHAR_RE.search(stmt)
            warns.append(
                Warn(
                    nid,
                    "箭头测试(inference)",
                    f"含 {len(arrows)} 个箭头,一个 inference 塞了多步推导,应拆开成多个节点",
                    _snippet(stmt, m),
                )
            )
    return warns


def check_forward_ref(node: dict[str, Any]) -> list[Warn]:
    """rubric #5:无前向引用。fact/inference 正文不该指向下游(解法/决策)。"""
    nid, kind, stmt = node.get("id"), node.get("kind"), node.get("statement") or ""
    if kind not in CLAIM_KINDS:
        return []
    m = _FORWARD_REF_RE.search(stmt)
    if not m:
        return []
    return [
        Warn(
            nid,
            "前向引用",
            "fact/inference 正文引用了下游节点(解法/决策),依赖方向反了——应由下游节点 dep 回本节点",
            _snippet(stmt, m),
        )
    ]


def check_provenance_smuggling(node: dict[str, Any]) -> list[Warn]:
    """rubric #6:provenance 匹配内容。永真/静态来源里藏实验痕迹 = 走私。

    数字/日期只扫 statement(evidence 里的日期是正常"哪天验的"元数据,不是走私信号,扫它噪音
    极大);实验用词(P99/ms/命中率/延迟/实测...)扫 statement+evidence 合并文本(这是精确
    信号——真走私的节点会在 evidence 里老实写实测细节)。
    """
    nid, kind = node.get("id"), node.get("kind")
    prov = node.get("provenance")
    if kind != "fact" or not prov or _EXPERIMENTAL_PROVENANCE_NAME_RE.search(prov):
        return []  # provenance 名字本身像"实验类"(measurement/empirical/...) → 不查,那是正常来源
    stmt = node.get("statement") or ""
    evidence = str(node.get("evidence") or "")
    combined = f"{stmt}\n{evidence}"

    hits: list[tuple[str, re.Match[str]]] = []
    m = _DIGIT_RUN_RE.search(stmt)
    if m:
        hits.append(("statement 里疑似实测数字", m))
    m = _DATE_RE.search(stmt)
    if m:
        hits.append(("statement 里出现日期", m))
    m = _EXPERIMENT_WORD_RE.search(combined)
    if m:
        hits.append(("实验用词(P99/ms/命中率/延迟/实测...)", m))
    if not hits:
        return []
    kinds_found = "、".join(k for k, _ in hits)
    _, first_m = hits[0]
    return [
        Warn(
            nid,
            "provenance走私",
            f"provenance={prov}(声称永真/静态来源),但混了实验痕迹({kinds_found})"
            "——疑似实测数字借永真/静态来源的壳逃 repro 校验,应归实验类 provenance(如 measurement)+ repro",
            _snippet(combined, first_m),
        )
    ]


def check_narrative(node: dict[str, Any]) -> list[Warn]:
    """rubric #8:上下文无关。statement 混了会话叙事 = 该挪去 evidence/changelog。"""
    nid, stmt = node.get("id"), node.get("statement") or ""
    m = _NARRATIVE_RE.search(stmt)
    if not m:
        return []
    return [
        Warn(
            nid,
            "上下文叙事",
            "statement 混了会话历史/迭代过程叙事,给没参与过会话的人读不懂,应挪去 evidence/changelog",
            _snippet(stmt, m),
        )
    ]


def check_title_declarative(node: dict[str, Any]) -> list[Warn]:
    """title 约定:fact/inference/decision 的 title 应是**陈述句**(事实本身/结论/最终决策),
    只有 question 的 title 是问句。非 question 节点的 title 写成问句 = 违约定。"""
    nid, kind = node.get("id"), node.get("kind")
    title = (node.get("title") or "").strip()
    if kind != "question" and title and (title.endswith("?") or title.endswith("？")):
        return [
            Warn(
                nid,
                "title问句",
                f"kind={kind} 的 title 是问句「{title}」——非 question 节点的 title 应是陈述句"
                "(fact 写事实本身 / inference 写结论 / decision 写最终决策),别写成'回答什么问题'",
                title,
            )
        ]
    return []


def check_cited_not_dep(by_id: dict[str, dict[str, Any]]) -> list[Warn]:
    """statement/evidence 里点名了图中另一个节点,却没把它列进 deps。

    典型形态:某节点的 evidence 写着「这一半的论证见 <另一节点>」,而 deps 里没有它 ——
    依赖只存在于散文里,图上看不见,查询与影响分析全都照不到。同源的还有两种:
    下游节点的证据直接引用了上游产物却没连边;以及**引用错节点**(文字读着通顺,
    点的号却是另一条命题)。三种都靠人眼撞见,不该。

    **这是 WARN 不是错**:正文里「另见 XX」「与 XX 并列」「反向见 XX」这类交叉引用
    是正常的,不该都变成 deps。它只负责把「散文里提到、deps 里没有」这件事摆到台面上,
    由人判断是缺边还是纯引用。

    **反向边算已连**(2026-08-06):被点名者若已经把点名者列进自己的 deps/references/
    targets,这条关系就已经在图上了,只是写在另一侧 —— 缺口节点 F 被下游 J 依赖、
    F 的正文又说明「本缺口是 J 的哪个数字对不上」是最常见的形态。旧版对这种一律报警,
    实测三张图里 28 条 WARN 全属此类;而唯一的「补边」动作会反手造出 J→F、F→J 的
    对穿,把该修的信号变成噪音。
    """
    out: list[Warn] = []
    if not by_id:
        return out
    # 直接拿图里**真实存在的 id** 拼词表,而不是写死 `[FJDQ]\d+` —— id 前缀是项目
    # 自定义的(config.id_prefix_by_kind),写死一套就只对自己这个项目有效。
    # 长的排前面,免得 `J5` 先匹配掉 `J53` 的前两个字符。
    ids_re = re.compile(r"(?<![A-Za-z0-9])(" +
                        "|".join(re.escape(i) for i in
                                 sorted(by_id, key=len, reverse=True)) +
                        r")(?![A-Za-z0-9])")

    def _links(n: dict[str, Any]) -> set[str]:
        # references 与 targets 都是**类型化正向指针**:点名者已经在图上把关系
        # 表出来了,只是它不是「前提」。算作已列,否则「把纯引用从 deps 挪到
        # references」这个正确动作反而会挨骂。
        return (set(n.get("deps") or [])
                | set(n.get("references") or [])
                | set(n.get("targets") or []))

    for nid, node in by_id.items():
        if node.get("kind") not in CLAIM_KINDS:
            continue
        deps = _links(node)
        blob = f"{node.get('statement') or ''} {node.get('evidence') or ''}"
        seen: set[str] = set()
        for m in ids_re.finditer(blob):
            tgt = m.group(1)
            if tgt == nid or tgt in deps or tgt in seen:
                continue
            if nid in _links(by_id.get(tgt) or {}):
                continue        # 反向边已存在:关系在图上,只是写在另一侧
            seen.add(tgt)
            out.append(Warn(nid, "点名却未列依赖",
                            f"正文/证据里提到 {tgt},但 deps 里没有它——"
                            f"是缺一条边,还是纯交叉引用?", _snippet(blob, m)))
    return out


def check_duplicates(by_id: dict[str, dict[str, Any]]) -> list[Warn]:
    """rubric #12:无重复陈述。跨节点重复出现的 4+ 位数字/引用短语。

    **每组只报一条**(2026-07-14 剪枝):旧版对每个撞点、每个涉及节点都报一条,同一撞点被放大成
    N 条噪音。现在同一个 token 撞到的一组节点只报一条,把参与节点列出来即可。
    """
    token_to_nodes: dict[str, set[str]] = {}
    for nid, node in by_id.items():
        stmt = node.get("statement") or ""
        for m in _DIGIT_RUN_RE.finditer(stmt):
            token_to_nodes.setdefault(m.group(0), set()).add(nid)
        for m in _QUOTED_PHRASE_RE.finditer(stmt):
            phrase = next(g for g in m.groups() if g)
            token_to_nodes.setdefault(phrase, set()).add(nid)

    warns: list[Warn] = []
    for token, nids in sorted(token_to_nodes.items()):
        if len(nids) < 2:
            continue
        ordered = sorted(nids)
        warns.append(
            Warn(
                ordered[0],
                "重复陈述",
                f"数字/短语 {token!r} 同时出现在 {', '.join(ordered)},疑似重复陈述,"
                "只该有一处原始定义、其余改成 deps 引用(token 撞不上的'换说法说同一件事'靠 rg_review 判)",
                token,
            )
        )
    return warns


# 回退/撤回类词(某节点**紧邻**它 = 那节点被推翻/回退)。窗口内出现才算,避免整条 changelog 误伤。
_REVERT_WORDS_RE = re.compile(r"回退|回滚|已撤回|revert|checkout|已弃用|证伪|已推翻|不再生效")
# 施动性回退动词(带"了"):"X 证伪了/推翻了 …" 里 X 是做这个动作的主体,自己仍成立、不是被回退。
# 用于紧跟 id 之后的判定(排除可选标点),把施动者从僵尸候选里剔除。
_SUBJECT_REFUTE_RE = re.compile(r"^[,，、)\)\s]*(?:证伪|推翻|否定|驳倒|证明)[了]")
# "仍是当前真相"的排除词:id 附近有这些 = 它是新结论/保留生效,不是被回退(如"以 D1 现表述为准")。
_STILL_CURRENT_RE = re.compile(r"为准|现表述|保留|仍(?:然)?|生效|不改|依旧|沿用|采纳")
_NODE_ID_RE = re.compile(r"\b[A-Z]\d+\b")
_ACTIVE_STATUSES = {"verified", "unverified", "active", "open", "answered"}
_PROX = 24  # id 与回退词的邻近窗口(半径,字符)


def check_changelog_status_consistency(data: dict[str, Any], by_id: dict[str, dict[str, Any]]) -> list[Warn]:
    """整图自检:changelog 里某节点**紧邻**回退/撤回/证伪词,但该节点 status 还"活着" = **僵尸节点**
    (真理源与 changelog 历史分裂)。**保守**:只在 id 与回退词邻近(±24 字)且附近无"为准/保留/生效"
    这类"仍是当前真相"排除词时才报。这是可机械查的一致性,但边界情形(如"旧值作废、以 X 为准",X 是
    新真相不是被回退)靠排除词兜、兜不住的留给 LLM 深评——**这正是"脚本粗筛 + LLM 判断"分工的例子**。
    """
    warns: list[Warn] = []
    seen: set[tuple[str, str]] = set()
    for entry in data.get("changelog") or []:
        if not isinstance(entry, dict):
            continue
        text = f"{entry.get('change', '')}\n{entry.get('review', '')}"
        date = entry.get("date", "?")
        id_spans = [(im.start(), im.end(), im.group(0)) for im in _NODE_ID_RE.finditer(text)]
        for m in _NODE_ID_RE.finditer(text):
            nid = m.group(0)
            node = by_id.get(nid)
            if node is None or node.get("status") not in _ACTIVE_STATUSES:
                continue
            # 施动者规则:"X 证伪了/推翻了 …" 里 X 是**做证伪的主体**(它仍成立),不是被证伪的。
            # id 紧跟(隔可选标点)一个"施动性回退动词+了" → 跳过,别把施动者误判成僵尸。
            if _SUBJECT_REFUTE_RE.match(text[m.end() : m.end() + 10]):
                continue
            window = text[max(0, m.start() - _PROX) : m.end() + _PROX]
            rev = _REVERT_WORDS_RE.search(window)
            if not rev:
                continue  # 附近没有回退词 → 只是被提及、不是被回退
            # 最近 id 优先:把 window 内回退词的真实位置换算回全局,若它与本 id 之间还夹着**另一个**
            # node id,说明回退词更该归那个更近的 id(如"证伪…J2)→…(D1)"里回退词属 J2 不属 D1)→ 跳过。
            rev_start = max(0, m.start() - _PROX) + rev.start()
            lo, hi = min(rev_start, m.start()), max(rev_start, m.end())
            if any(s >= lo and e <= hi and other != nid for (s, e, other) in id_spans):
                continue
            # "仍是当前真相"排除词用更宽的窗口(±50)——"保留生效的是…D18" 这类,肯定词离 id 更远
            wide = text[max(0, m.start() - 50) : m.end() + 50]
            if _STILL_CURRENT_RE.search(wide):
                continue  # 附近有"为准/保留/生效" → 它是当前真相,不是僵尸
            key = (nid, str(date))
            if key in seen:
                continue
            seen.add(key)
            fix = "inactive" if node.get("kind") == "decision" else "retracted"
            warns.append(
                Warn(
                    nid,
                    "疑似僵尸",
                    f"changelog({date}) 里 {nid} 紧邻回退/撤回词,但 status 还是 "
                    f"{node.get('status')!r}(疑似应改 {fix};人工/LLM 确认它是否真被回退)",
                    _snippet(text, m),
                )
            )
    return warns


# 实验验证/推翻的节点,evidence 应指向那次的 log/trace(可追溯)。匹配"像 log/trace/文件位置"的串。
_LOG_POINTER_RE = re.compile(
    r"logs?[/\\]|[\w.\-/]+\.(?:jsonl|log|txt|csv|py|json|trace)\b|\btrace\b|运行记录|验证记录|回归记录|log\s*[:：@]",
    re.IGNORECASE,
)


def check_experimental_needs_log(node: dict[str, Any]) -> list[Warn]:
    """实验验证/推翻的节点必须标注可追溯的 log/trace 位置(在 evidence 里指到具体 log)。
    适用:①measurement 类 fact(靠实验验证)②retracted 的 claim(被实验证伪)③inactive 的 decision
    (被实验推翻/弃用)。repro 是"怎么重跑"的命令,evidence 是"那次验证/推翻的 log 在哪"。"""
    kind, prov, status = node.get("kind"), node.get("provenance") or "", node.get("status")
    is_exp_fact = kind == "fact" and _EXPERIMENTAL_PROVENANCE_NAME_RE.search(prov)
    is_refuted = (kind in CLAIM_KINDS and status == "retracted") or (kind == "decision" and status == "inactive")
    if not (is_exp_fact or is_refuted):
        return []
    ev = (node.get("evidence") or "").strip()
    what = "实验验证的实测 fact" if is_exp_fact else ("被证伪的结论(retracted)" if kind in CLAIM_KINDS else "被推翻/弃用的决策(inactive)")
    if not ev:
        return [Warn(node.get("id"), "缺log记录", f"{what} 的 evidence 为空——必须标注那次验证/推翻的 log/trace 在哪(可追溯)")]
    if not _LOG_POINTER_RE.search(ev):
        return [Warn(node.get("id"), "log位置不明", f"{what} 的 evidence 未见明确的 log/trace/文件位置,应指到具体 log", ev[:40])]
    return []


def check_defeasible_echo(node: dict[str, Any]) -> list[Warn]:
    """defeasible 判断标了 verified,但 evidence 未见独立实验 log = 疑似"回声"(只引前提当验证)。
    可废止推论的 verified 必须靠**独立于前提的正交经验证据**;evidence 里连个 log/trace 都没有,
    多半是拿前提重述一遍充当验证。deductive 推论豁免(它的 evidence 是证明/推导复核,不是实验 log)。
    derivation 未标按缺省 defeasible 处理(所以未标的 verified inference 也会被扫,正是要复审的对象)。"""
    if node.get("kind") != "inference" or node.get("status") != "verified":
        return []
    if node.get("derivation") == "deductive":
        return []  # 演绎推论:evidence 是证明,不该要求实验 log
    ev = (node.get("evidence") or "").strip()
    if not ev or not _LOG_POINTER_RE.search(ev):
        return [Warn(
            node.get("id"), "回声式verified",
            "defeasible 判断标了 verified,但 evidence 未见独立实验 log/trace——可废止推论须靠正交经验证据,"
            "只引前提=回声。补那次确认实验的 log,或降回 unverified",
            ev[:40],
        )]
    return []


def check_defeasible_vs_proof_basis(node: dict[str, Any]) -> list[Warn]:
    """derivation=defeasible 却把 basis 记成「某某的证明」= 自相矛盾。

    `paper-proof`/`third-party-formal`/`machine-proof` 都在说「这条有证明」,
    而 defeasible 是「可废止推论」——可被新证据推翻,正因为它**没有**证明。
    实测撞见过:某节点 basis=paper-proof,而它自己的 title 就写着
    「论文给出论证但未给出不可能性证明」—— 声称有证明,又说没有。
    这类 basis 该记成 heuristic(经验论断/建模假设)。
    """
    PROOF_BASIS = {"paper-proof", "third-party-formal", "machine-proof"}
    if node.get("kind") != "inference":
        return []
    if node.get("derivation") != "defeasible" or node.get("basis") not in PROOF_BASIS:
        return []
    return [Warn(
        node.get("id"), "可废止却记成证明",
        f"derivation=defeasible(可被新证据推翻)却配 basis={node.get('basis')}"
        f"(在说「这条有证明」)——二者矛盾。若只是论证/经验推断,basis 应记 heuristic;"
        f"若真有证明,derivation 应是 deductive",
        (node.get("title") or "")[:40],
    )]


def check_deductive_ready(by_id: dict[str, dict[str, Any]]) -> list[Warn]:
    """待收割提示:deductive 推论仍 unverified、但其 claim 前提已全部 verified —— 复核一遍推导即可 verified,
    几乎零成本。这是机会提示(不是错),对应 LIFECYCLE §7"机器只提示、不自动标"。"""
    warns: list[Warn] = []
    for nid, node in by_id.items():
        if (node.get("kind") == "inference" and node.get("status") == "unverified"
                and node.get("derivation") == "deductive"):
            claim_deps = [
                by_id[d] for d in (node.get("deps") or [])
                if d in by_id and by_id[d].get("kind") in CLAIM_KINDS
            ]
            # **必须认 proven,不只是 verified**。`proven`(机器证明)比 `verified`
            # (经验证据)更强,而原先只比对 == "verified" —— 于是一条依赖全是机器
            # 证明的 deductive 推论**永远不会**被提示收割:**依赖越强,检查越沉默**,
            # 正好反了。实测撞见:某节点 deps = [proven, proven, verified],
            # 三条都确定,却一声不吭。
            if claim_deps and all(d.get("status") in CERTAIN_CLAIM_STATUSES
                                  for d in claim_deps):
                kinds = sorted({d.get("status") for d in claim_deps})
                warns.append(Warn(
                    nid, "待收割",
                    f"deductive 推论 deps 已全部确定({'/'.join(kinds)}),"
                    f"复核一遍推导即可标 verified(不需实验)",
                ))
    return warns


def check_unverified_with_soft_deps(by_id: dict[str, dict[str, Any]]) -> list[Warn]:
    """声明 `unverified`、脚下却压着软依赖 —— 图上读不出「软的到底是谁」。

    这是本项目反复踩到的一类(J45 / J17 / J77 / J65 / J66 都是),每次都以
    「为什么依赖都绿了它还是灰的」的形式回来。根子在于 `unverified` 被当成了两件事:

      ① **本条自身没证**(自己那一步就站不住);
      ② **上游软**(自己那一步没问题,只是前提没坐实)。

    ②有专门的状态 `conditional`,可是不写就没人拦着。于是同一形状的节点会被记成
    不同状态 —— 实测撞见 J56 / J66 / J81 三条压着同一条未证前提 F30,前两条记
    `unverified`、第三条记 `conditional`。读图的人无从判断哪个是对的。

    三种收场,都要人来判(所以是 WARN 不是 error):
      * 依赖确实是前提、自己那一步站得住 → 改 `conditional`;
      * 依赖只是出处、不是前提         → 挪到 `references`(不传播不确定性);
      * 自己**另有**缺口               → 按铁律把那块缺口拆成独立的未证节点,
        本条随之变 `conditional`(拆完就不会再命中本检查)。

    只在**有软依赖**时报。无依赖的叶子缺口(F30、F50 这种)记 `unverified` 是对的,
    正是它们让上面的 `conditional` 指得出自己压着谁。
    """
    warns: list[Warn] = []
    soft = UNCERTAIN_CLAIM_STATUSES
    for nid, node in by_id.items():
        if node.get("kind") not in CLAIM_KINDS or node.get("status") != "unverified":
            continue
        bad = [d for d in (node.get("deps") or [])
               if d in by_id and by_id[d].get("kind") in CLAIM_KINDS
               and by_id[d].get("status") in soft]
        if bad:
            warns.append(Warn(
                nid, "未证含义不清",
                f"声明 unverified,却还压着软依赖 {'/'.join(sorted(bad))} —— "
                f"读图的人分不出是「本条自身没证」还是「只是上游软」。"
                f"自己那一步站得住就改 conditional;那些依赖只是出处就挪到 references;"
                f"自己另有缺口就把缺口拆成独立节点(拆完本条也是 conditional)",
            ))
    return warns


def check_counter_evidence(node: dict[str, Any], by_id: dict[str, dict[str, Any]]) -> list[Warn]:
    """反例的两类提示(硬的那条——verified 却有未消解反例——在 rg_validate 第 12 条)。

    ① 未证的 claim 挂着未消解的反例 → 提示"待诊断",把 LIFECYCLE §6b 的处理顺序写在脸上。
       不按 status 就断言"必然漏了条件":标着 verified 的前提照样可能当初就验错了,
       顺序永远是先复现反例、再怀疑前提,前提复核通过才轮到隐藏条件。
    ② 反例没写 conditions → 差异法没有原料。只有结果没有条件的反例,只能拿来投票,
       而投票恰恰是这里要杜绝的消解方式。"""
    ce = node.get("counter_evidence")
    if node.get("kind") not in CLAIM_KINDS or not isinstance(ce, list):
        return []
    out: list[Warn] = []
    nid = node.get("id")
    open_items = [e for e in ce if isinstance(e, dict) and e.get("resolved_by") is None]
    if open_items and node.get("status") not in CERTAIN_CLAIM_STATUSES and node.get("status") != "retracted":
        deps = [by_id.get(d) for d in (node.get("deps") or [])]
        claim_deps = [d for d in deps if d and d.get("kind") in CLAIM_KINDS]
        solid = all(d.get("status") in CERTAIN_CLAIM_STATUSES for d in claim_deps)
        head = ("" if solid else "本条还有未证的前提,它们是第一嫌疑。")
        out.append(Warn(
            nid, "反例待诊断",
            f"{len(open_items)} 条。{head}按顺序查:⓪原样复现反例 ①怀疑前提(回看当初怎么来的、在反例环境里重测)"
            "②前提都过了,才断定漏了一个图上没写的条件 ③弄到一个正例(没有就回前提被验证的环境造正对照),"
            "逐项对比两边 conditions,差异项即候选 ④同环境只翻转一项做判别实验。详见 LIFECYCLE §6b",
        ))
    for i, e in enumerate(ce):
        if isinstance(e, dict) and not str(e.get("conditions") or "").strip():
            out.append(Warn(
                nid, "反例缺实验条件",
                f"counter_evidence[{i}] 没写 conditions —— 没有条件就没法做差异对比,只剩投票。"
                "同时补上本条自己那次实验的 conditions",
                str(e.get("evidence") or "")[:40],
            ))
    if ce and not str(node.get("conditions") or "").strip():
        out.append(Warn(
            nid, "反例缺实验条件",
            "本条有反例,但没写自己那次支持实验的 conditions —— 差异法要两边逐项对,只有一边等于没有",
        ))
    return out


# ── 可废止推理的三种常见漏洞(rubric #17-19)─────────────────────────────────
# 归纳 / 溯因 / 类比在 schema 里都叫 defeasible,验证标准一样(要独立证据),但最容易犯的错不一样,
# 而且在真实图里都出现过:白盒 JH60「查表路线注定可破」(3 个样本)、JH138「算术编码类对 DFA 免疫」
# (后被判一般化过强)、846「与 811 逐 opcode 同构 → 流水线免改复用」(差异恰好藏在注入点上)。
# 只扫 defeasible(含未标 derivation 的 inference —— 缺省就是 defeasible):演绎推论里的「所有」
# 「必然」是数学本分,不该报。信号词是**提示**不是判决,所以是 WARN。
# 「一定」只算副词用法:「一定程度 / 一定的 / 一定规模」是数量词,不是全称。
_UNIVERSAL_RE = re.compile(r"总是|永远|一定(?!程度|的|规模|数量|比例|量|商)|注定|必然|必定|一律|所有|全部|无一|从不|都不|均不|免疫|绝不|不可能")
_ABDUCTION_RE = re.compile(r"唯一(?:能|可|的)?解释|只能解释|只能是|最(?:合理|可能|好)的解释|唯一说得通")
_ANALOGY_RE = re.compile(r"同构|同族|同源|同一模板|同(?:一)?家族|同款|照搬|免改复用|同理可得|类比|可迁移|同样适用")


def check_defeasible_weak_spots(node: dict[str, Any]) -> list[Warn]:
    """可废止推论里三种信号词各提示一次:全称断言要交代样本与范围、溯因要列竞争假说、
    类比要写明核对过的相似点与没核对的差异。"""
    if node.get("kind") != "inference" or node.get("derivation") == "deductive":
        return []
    if node.get("status") == "retracted":
        return []
    text = f"{node.get('title') or ''} {node.get('statement') or ''}"
    out: list[Warn] = []
    m = _UNIVERSAL_RE.search(text)
    if m:
        out.append(Warn(
            node.get("id"), "归纳·全称断言",
            "可废止推论用了全称说法 —— 写明它是从多少个样本归纳的、适用范围到哪;"
            "样本少就收窄措辞(rubric #17)",
            _snippet(text, m),
        ))
    m = _ABDUCTION_RE.search(text)
    if m:
        out.append(Warn(
            node.get("id"), "溯因·缺竞争假说",
            "「唯一能解释」要有对照:把考虑过并排除的其他解释写进 evidence 或建成 retracted 节点(rubric #18)",
            _snippet(text, m),
        ))
    m = _ANALOGY_RE.search(text)
    if m:
        out.append(Warn(
            node.get("id"), "类比·差异未核对",
            "类比 / 迁移类推论:写明核对过哪些相似点、还有哪些差异没核对 —— 隐藏条件最常藏在这里(rubric #19)",
            _snippet(text, m),
        ))
    return out


def check_conflicts(by_id: dict[str, dict[str, Any]]) -> list[Warn]:
    """声明了 conflicts_with、但还没对账完的提示(两边都 verified 的硬情形在 rg_validate 第 13 条)。"""
    out: list[Warn] = []
    for nid, node in by_id.items():
        for other in node.get("conflicts_with") or []:
            o = by_id.get(other)
            if not o or node.get("status") == "retracted" or o.get("status") == "retracted":
                continue
            out.append(Warn(
                nid, "冲突待对账",
                f"与 {other} 声明为互相冲突,两边都还没收窄或撤回。把两边的支持实验当一正一反,"
                "按 LIFECYCLE §6b 的分支找出各自成立的条件;对账完把冲突声明删掉、changelog 记一笔",
            ))
    return out


NODE_CHECKS = (
    check_multi_claim,
    check_verification_fanout,
    check_arrow_test,
    check_forward_ref,
    check_provenance_smuggling,
    check_narrative,
    check_title_declarative,
    check_experimental_needs_log,
    check_defeasible_echo,
    check_defeasible_vs_proof_basis,
    check_defeasible_weak_spots,
)


def _transitive_deps(by_id: dict[str, dict[str, Any]], nid: str) -> set[str]:
    seen: set[str] = set()
    work = list(by_id.get(nid, {}).get("deps") or [])
    while work:
        d = work.pop()
        if d in seen or d not in by_id:
            continue
        seen.add(d)
        work.extend(by_id[d].get("deps") or [])
    return seen


def check_proof_uses_vs_deps(by_id: dict[str, dict[str, Any]],
                             facts: dict[str, Any] | None) -> list[Warn]:
    """证明**实际用到**的前提,图上有没有对应的边。

    这是本文件里**假阳最低**的一条:它不猜语义,只做集合比对。若节点 N 的证明里
    调用了节点 M 登记的那条定理,那 M 就是 N 的前提 —— 图上没有 N ⇢ M 的通路,
    就是**确定**缺边,不是"疑似"。

    数据来自 `rg_verify.py --facts-out` 落下的旁车(本文件不碰证明器 —— 没装的人
    也要能跑 audit)。旁车不存在就跳过,这不是错。

    只比对**登记在图上的**声明:证明里还会用到大量定义与辅助引理,它们不是图上的
    命题,不该要求连边。
    """
    if not facts:
        return []
    # 一条声明可能登记在**多个**节点上(同一个定理同时给两条命题当证据,合法)。
    # 因此是 decl → 节点**集合**;用字典只留最后一个会静默张冠李戴,
    # 表现为"报了一条其实连着的边",而且指的还是错的那个节点。
    decl2nodes: dict[str, set[str]] = {}
    for nid, node in by_id.items():
        for e in (node.get("verification") or []):
            if e.get("decl"):
                decl2nodes.setdefault(str(e["decl"]), set()).add(nid)

    out: list[Warn] = []
    for nid, entries in (facts.get("nodes") or {}).items():
        if nid not in by_id:
            continue
        reach = _transitive_deps(by_id, nid) | {nid}
        for e in entries:
            for used in sorted(e.get("uses") or []):
                owners = decl2nodes.get(used)
                # 只要**任一**登记者可达,这条前提在图上就是连着的
                if not owners or owners & reach:
                    continue
                who = " 或 ".join(sorted(owners))
                out.append(Warn(
                    nid, "证明用到了图上没连的前提",
                    f"`{str(e.get('decl')).rsplit('.', 1)[-1]}` 的证明里用到了 "
                    f"`{used.rsplit('.', 1)[-1]}`(登记在 {who}),但从 {nid} 沿 deps "
                    f"走不到它 —— 缺一条边。**若补边会成环,说明真正的问题是节点不原子**:"
                    f"证明之间不可能循环,环只会由「一个节点捆了多条走向不同的定理」造出来",
                ))
    return out


def load_facts(yaml_path: Path | None) -> dict[str, Any] | None:
    """读同名旁车 `<图谱名>.facts.json`(由 rg_verify --facts-out 生成)。没有就返回 None。"""
    if yaml_path is None:
        return None
    p = yaml_path.with_suffix("").with_suffix(".facts.json") \
        if yaml_path.suffix in {".yaml", ".yml"} else None
    if p is None:
        p = Path(str(yaml_path) + ".facts.json")
    if not p.exists():
        p = yaml_path.with_name(yaml_path.stem + ".facts.json")
    if not p.exists():
        return None
    try:
        return json.loads(p.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def check_fact_depends_on_inference(by_id: dict[str, dict[str, Any]]) -> list[Warn]:
    """`fact` 把 `inference` 列进 deps —— kind 判错的信号。

    判据(与 kind 的定义同一条):**这条断言的真假,是由图内其它节点决定,还是由图外的
    东西决定**。图外(文档说了什么、第三方文献、数学永真、我们跑出来的数字)→ fact;
    图内(从 deps 推出)→ inference。所以一条 fact 依赖 inference,等于说它的真假被图内的
    推导决定 —— 那它就该是 inference。

    实测里这条抓到的三种形态:
      · 台账/审计类 fact 把**被审计的对象**写进了 deps(跑一次脚本就重新得出结论,
        不该继承被审对象的不确定性)——该改 `references`;
      · 「我把这几块拼起来,所以结论成立」的装配判断挂成了 fact ——该改 inference;
      · 第三方文献的出处 fact 反过来依赖我们自己的建模节点 ——方向反了。

    **fact → fact 不报**:那是**对象定义链**(「私钥 $B\\in SL_2(R)$」依赖「$R$ 的定义」、
    「$\\mathrm{Gal}(K/Q)$ 非循环」依赖「$K$ 是哪个域」)—— fact 允许有上游的唯一例外。
    这种边传的是**适用性**不是真值:上游若是我们把规范读错了,下游的数学本身仍真,但不再谈论
    我们要谈的那个对象。保留它,「取消'照抄规范'这类证据」的查询才会给出正确答案;挪进
    `references` 的话下游会独自站着,图上看起来「基础仍然成立」,而它已与被研究的系统无关。
    详见 `docs/SCHEMA.md` 不变量 3 下的说明。
    """
    out: list[Warn] = []
    for nid, node in by_id.items():
        if node.get("kind") != "fact":
            continue
        bad = [d for d in (node.get("deps") or [])
               if (by_id.get(d) or {}).get("kind") == "inference"]
        if bad:
            out.append(Warn(
                nid, "fact 依赖推论",
                f"fact 把推论 {', '.join(bad)} 列进 deps —— 它的真假若真由图内推导决定,"
                f"该改 kind=inference;若只是「指向被审计/被引用的对象」,该改 references",
                (node.get("title") or node.get("statement") or "")[:60]))
    return out


def check_scope(data: dict[str, Any]) -> list[Warn]:
    """`scope:` 块写坏了 —— **只在写了的时候查**。

    没写 `scope:` 不在这里报:那是开工门禁(SKILL.md)的事,不是 lint 的事;在这报只会让所有
    存量图一夜变黄,而黄灯太多等于没有灯。写了但写坏了才是这条要抓的 —— 尤其"直接照模板填"
    这条路上没有访谈过程兜底,`out` 忘了填、`boundary` 漏了 verdict 都不会有人当场指出来,
    而一个 `out` 为空的范围块在越界审查里**一律放过**,看起来有保护、实际等于没写。
    """
    scope = data.get("scope")
    if scope is None:
        return []
    if not isinstance(scope, dict):
        return [Warn("(图)", "适用范围", "顶层 scope: 不是映射,整块会被忽略")]

    out: list[Warn] = []
    if not scope.get("question"):
        out.append(Warn("(图)", "适用范围",
                        "scope 缺 question —— 说不出这张图要回答的那个问题,in/out 就没有基准"))
    if not scope.get("in"):
        out.append(Warn("(图)", "适用范围", "scope 缺 in(哪些内容进图)"))
    if not scope.get("out"):
        out.append(Warn("(图)", "适用范围",
                        "scope 的 out 为空 —— out 才是挡得住节点的那条线,"
                        "只有 in 的范围块在越界审查里一律放过,等于没写"))
    for key in ("in", "out"):
        for i, item in enumerate(scope.get(key) or []):
            if not isinstance(item, str) or not item.strip():
                out.append(Warn("(图)", "适用范围", f"scope.{key}[{i}] 不是非空字符串"))
    for i, b in enumerate(scope.get("boundary") or []):
        if not isinstance(b, dict):
            out.append(Warn("(图)", "适用范围", f"scope.boundary[{i}] 该是 {{case, verdict, why}} 映射"))
            continue
        if b.get("verdict") not in ("in", "out"):
            out.append(Warn("(图)", "适用范围",
                            f"scope.boundary[{i}] 的 verdict 该是 in 或 out,"
                            f"当前 {b.get('verdict')!r} —— 判例不给判决就不是判例",
                            str(b.get("case", ""))[:40]))
        if not b.get("why"):
            out.append(Warn("(图)", "适用范围",
                            f"scope.boundary[{i}] 缺 why —— 评审员照判例判,但不知道理由就没法"
                            f"判断新情况像不像它", str(b.get("case", ""))[:40]))
    return out


def audit(data: dict[str, Any], facts: dict[str, Any] | None = None) -> list[Warn]:
    by_id = _nodes_by_id(data)
    warns: list[Warn] = []
    for nid in by_id:
        node = by_id[nid]
        for check in NODE_CHECKS:
            warns.extend(check(node))
    warns.extend(check_duplicates(by_id))
    warns.extend(check_cited_not_dep(by_id))
    warns.extend(check_proof_uses_vs_deps(by_id, facts))
    warns.extend(check_changelog_status_consistency(data, by_id))
    warns.extend(check_deductive_ready(by_id))
    warns.extend(check_unverified_with_soft_deps(by_id))
    warns.extend(check_fact_depends_on_inference(by_id))
    warns.extend(check_scope(data))
    for n in by_id.values():
        warns.extend(check_counter_evidence(n, by_id))
    warns.extend(check_conflicts(by_id))
    return warns


# ── 整图级统计 ──────────────────────────────────────────────────────────────


def compute_stats(data: dict[str, Any]) -> list[str]:
    by_id = _nodes_by_id(data)
    lines: list[str] = []
    if not by_id:
        return ["(空图,无统计)"]

    # kind 分布
    kind_counts: dict[str, int] = {}
    for node in by_id.values():
        kind_counts[node.get("kind", "?")] = kind_counts.get(node.get("kind", "?"), 0) + 1
    lines.append("节点数按 kind: " + ", ".join(f"{k}={v}" for k, v in sorted(kind_counts.items())))

    # 实测类 fact 的 repro 比例(provenance 名字像"实验类"的,如 measurement/…)
    measured = [
        n for n in by_id.values()
        if n.get("kind") == "fact" and _EXPERIMENTAL_PROVENANCE_NAME_RE.search(n.get("provenance") or "")
    ]
    with_repro = [n for n in measured if n.get("repro")]
    if measured:
        lines.append(
            f"实测类 fact 带 repro 比例: {len(with_repro)}/{len(measured)}"
            f" ({100 * len(with_repro) / len(measured):.0f}%)"
        )
    else:
        lines.append("实测类 fact 带 repro 比例: (无实测类 fact)")

    # statement 长度(**先剥掉 LaTeX 标记再数**)
    # 这条是"是不是在写日记"的代理指标,数的应该是**读者看到多少字**。statement 支持写
    # LaTeX 之后,`$P_{99} = 820\,\mathrm{ms}$` 字面 30 字、屏幕上只有 8 个字符宽 ——
    # 不剥的话,这个趋势指标会随"公式写得越来越规范"而单调上涨,彻底失去意义。
    lengths = [(nid, len(_strip_tex((n.get("statement") or "").strip()))) for nid, n in by_id.items()]
    if lengths:
        avg_len = sum(l for _, l in lengths) / len(lengths)
        max_id, max_len = max(lengths, key=lambda x: x[1])
        lines.append(f"statement 平均长度: {avg_len:.1f} 字;最长: {max_id}({max_len} 字)")

    # fact 复用率(被 >=2 个下游引用)
    facts = [nid for nid, n in by_id.items() if n.get("kind") == "fact"]
    dep_count: dict[str, int] = {}
    for node in by_id.values():
        for dep in node.get("deps", []) or []:
            dep_count[dep] = dep_count.get(dep, 0) + 1
    reused = [nid for nid in facts if dep_count.get(nid, 0) >= 2]
    if facts:
        lines.append(
            f"被 >=2 个下游引用的 fact 占比: {len(reused)}/{len(facts)}"
            f" ({100 * len(reused) / len(facts):.0f}%)——太低说明 fact 抽得不够基础、没人复用"
        )
    else:
        lines.append("被 >=2 个下游引用的 fact 占比: (无 fact 节点)")

    return lines


def main() -> int:
    ap = argparse.ArgumentParser(description="推理图谱质量检查(软 lint,启发式,rubric 判据见 docs/MODELING.md)")
    ap.add_argument("--yaml", type=Path, default=Path("docs/reasoning-graph.yaml"), help="推理图谱 yaml 路径")
    ap.add_argument("--strict", action="store_true", help="有 WARN 时退出码非 0(默认软检查恒 0,仅脚本自身出错才非 0)")
    ap.add_argument("--stats-only", action="store_true", help="只打印整图统计,跳过逐节点 WARN")
    args = ap.parse_args()

    if sys.platform == "win32":
        try:
            sys.stdout.reconfigure(encoding="utf-8")
            sys.stderr.reconfigure(encoding="utf-8")
        except Exception:
            pass

    try:
        data = yaml.safe_load(args.yaml.read_text(encoding="utf-8"))
    except Exception as e:  # noqa: BLE001
        print(f"ERROR: 读取/解析 yaml 失败: {e}", file=sys.stderr)
        return 2
    if not isinstance(data, dict):
        print("ERROR: yaml 顶层必须是 dict", file=sys.stderr)
        return 2

    warns = [] if args.stats_only else audit(data, load_facts(args.yaml))
    for w in warns:
        print(w.render())

    if warns:
        print(f"\n{len(warns)} 条 WARN(软检查,供人复核,不代表一定错)")
    else:
        print("\n无 WARN")

    print("\n── 整图统计 ──")
    for line in compute_stats(data):
        print(line)

    if args.strict and warns:
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
