#!/usr/bin/env python
"""推理图谱检索 + **压平导出**(给 reasoning-graph skill / AI 用,防图大了把整个 yaml 灌进上下文)。

单一源 docs/reasoning-graph.yaml。按 id/domain/kind/provenance/status/关键词/依赖关系过滤,
返回**紧凑单行**(id | kind | provenance | domain | status | title),可再 --show <id> 取详情。

**压平(--md)**:把整图(或过滤出来的子图 + 其全部传递前提)渲染成**自包含、拓扑序**的 markdown
(每节点:正文 + deps + 关键字段;scope/config 状态词表带头)。这是"把图谱压缩成扁平文本发给
干活 subagent 当领域记忆"的正规工具 —— 一行式 dump 只有 id/标题,subagent 拿它没法推理。

用法示例:
  python scripts/rg_query.py --domain login-perf --kind fact
  python scripts/rg_query.py --domain login-perf --domain search-perf   # --domain 可重复 = 并集
  python scripts/rg_query.py --provenance measurement         # 所有实测 fact(该有 repro)
  python scripts/rg_query.py --search "延迟"                   # 关键词(命中 title/statement)
  python scripts/rg_query.py --deps-of D1                     # D1 直接依赖谁
  python scripts/rg_query.py --dependents-of F7               # 谁依赖 F7(反向,改 F7 前必查)
  python scripts/rg_query.py --show F7                        # 单节点全文 + 证据
  python scripts/rg_query.py --stats                          # 各 domain/kind/provenance 计数
  python scripts/rg_query.py --md                             # 整图压平成 markdown(> 图.md)
  python scripts/rg_query.py --domain login-perf --domain search-perf --md   # 子图压平(自动并传递前提)
"""

from __future__ import annotations

import argparse
import sys
from pathlib import Path
from typing import Any

import yaml

_DEFAULT_YAML = Path(__file__).resolve().parents[1] / "docs" / "reasoning-graph.yaml"


def _load(yaml_path: Path) -> dict[str, Any]:
    with yaml_path.open("r", encoding="utf-8") as f:
        return yaml.safe_load(f) or {}


def _line(n: dict[str, Any]) -> str:
    prov = n.get("provenance", "-") if n.get("kind") == "fact" else "-"
    title = n.get("title") or (n.get("statement", "")[:40])
    return (
        f"{n['id']:<5} {n.get('kind', '?'):<9} {prov:<10} "
        f"{n.get('domain', '?'):<14} {n.get('status', '?'):<10} {title}"
    )


def _show(n: dict[str, Any]) -> str:
    out = [f"id: {n['id']}", f"kind: {n.get('kind')}"]
    if n.get("kind") == "fact":
        out.append(f"provenance: {n.get('provenance', '(未标)')}")
    out += [
        f"domain: {n.get('domain')}",
        f"status: {n.get('status')}",
        f"title: {n.get('title', '')}",
        f"statement: {n.get('statement', '')}",
        f"deps: {n.get('deps', [])}",
        f"evidence: {n.get('evidence')}",
    ]
    if n.get("repro"):
        out.append(f"repro: {n.get('repro')}")
    for i, e in enumerate(n.get("counter_evidence") or []):
        if isinstance(e, dict):
            tag = f"已消解 → {e['resolved_by']}" if e.get("resolved_by") else "**未消解**"
            out.append(f"counter_evidence[{i}]({tag}): {e.get('evidence')}"
                       + (f" | 条件: {e.get('conditions')}" if e.get("conditions") else ""))
    return "\n".join(out)


# ── 压平:--md ────────────────────────────────────────────────────────────────


def _recall(n: dict[str, Any] | None, fallback_id: str) -> str:
    """依赖行上的短召回 = 标题;没标题就正文前 40 字。"""
    if n is None:
        return f"{fallback_id}(不存在)"
    t = n.get("title")
    if t:
        return t
    s = (n.get("statement") or "").strip().replace("\n", " ")
    return s[:40] + ("…" if len(s) > 40 else "")


def _status_legend(data: dict[str, Any]) -> str:
    """状态词表说明:config 方言有就给,没有给默认。让拿图的 subagent 知道每个 status 多重。"""
    cfg = data.get("config") or {}
    svk = cfg.get("status_values_by_kind") if isinstance(cfg, dict) else None
    if isinstance(svk, dict) and svk:
        parts = []
        for kind in ("fact", "inference", "decision", "question"):
            vals = svk.get(kind)
            if vals:
                parts.append(f"{kind}: {'/'.join(vals)}")
        return "; ".join(parts)
    return ("fact/inference: verified · unverified · conditional(成立但压未证前提) · retracted(被证伪); "
            "decision: active(在试) · inactive(已回退); question: open · answered · dropped")


def _scope_lines(data: dict[str, Any]) -> list[str]:
    scope = data.get("scope")
    if not isinstance(scope, dict) or not (scope.get("in") or scope.get("out")):
        return ["未声明 scope —— 谨慎:worker 别产出图外主张,主 agent 别往这张图补无关知识"]
    out: list[str] = []
    if scope.get("question"):
        out.append(f"回答的问题:{scope.get('question')}")
    if scope.get("in"):
        out.append("进图:" + "；".join(f"「{x}」" for x in scope["in"]))
    if scope.get("out"):
        out.append("**明确不进**:" + "；".join(f"「{x}」" for x in scope["out"]))
    return out


def _topo(sel_ids: set[str], by_id: dict[str, dict[str, Any]]) -> list[str]:
    """拓扑序:每个节点排在其 deps 之后(在 sel_ids 内的 deps)。含环/悬空防御。"""
    order: list[str] = []
    done: set[str] = set()
    visiting: set[str] = set()

    def visit(nid: str) -> None:
        if nid in done:
            return
        if nid in visiting:  # 有环(不该有):按原始顺序放,别死循环
            return
        visiting.add(nid)
        for dep in by_id.get(nid, {}).get("deps") or []:
            if dep in sel_ids:
                visit(dep)
        visiting.discard(nid)
        done.add(nid)
        order.append(nid)

    for nid in sorted(sel_ids):
        visit(nid)
    return order


def _flatten(data: dict[str, Any], selected: list[dict[str, Any]],
             by_id: dict[str, dict[str, Any]], yaml_path: Path) -> str:
    """把 selected 连同其**全部传递前提**压成自包含拓扑序 markdown。

    悬空 deps(yaml 里引了却不存在 / 或只在图外)会显式标注,不静默吞掉。
    """
    # 闭包:把所选节点引用的前提(任意深度)一并纳入 —— 发给 worker 的切片必须是自洽的,
    # 不能给一堆引用了不存在的节点的结论。
    sel: set[str] = {n["id"] for n in selected}
    frontier = list(sel)
    while frontier:
        nid = frontier.pop()
        for dep in by_id.get(nid, {}).get("deps") or []:
            if dep in by_id and dep not in sel:
                sel.add(dep)
                frontier.append(dep)

    title = data.get("title") or "推理图谱"
    order = _topo(sel, by_id)
    lines = [
        f"# 图谱:{title}",
        f"> 节点 {len(order)} 个(yaml:{yaml_path.name})",
        "> 拓扑序(先依赖后结论)。每节点一行格式:`### id — kind · status · provenance · domain`。",
        "> 状态词表:" + _status_legend(data),
    ]
    lines += ["> " + s for s in _scope_lines(data)]
    lines.append("")

    dangling: set[str] = set()
    for nid in order:
        n = by_id[nid]
        kind = n.get("kind", "?")
        prov = n.get("provenance", "-") if kind == "fact" else "-"
        hdr = f"### {nid} — {kind} · {n.get('status', '?')} · {prov} · {n.get('domain', '?')}"
        if n.get("title"):
            hdr += f"\n标题:{n.get('title')}"
        st = (n.get("statement") or "").strip()
        lines.append(hdr)
        if st:
            lines.append(st)
        dep_ids = n.get("deps") or []
        if dep_ids:
            refs = []
            for d in dep_ids:
                dn = by_id.get(d)
                if dn is None:
                    refs.append(f"{d}(**悬空,图上不存在**)")
                    dangling.add(d)
                elif d in sel:
                    refs.append(f"{d}({_recall(dn, d)})")
                else:
                    refs.append(f"{d}(**未入本导出**,{_recall(dn, d)})")
            lines.append("deps:" + "、".join(refs))
        extra = []
        if kind == "fact" and n.get("provenance"):
            extra.append(f"provenance={n.get('provenance')}")
        if n.get("evidence"):
            extra.append(f"证据:{n.get('evidence')}")
        if n.get("repro"):
            extra.append(f"repro:{n.get('repro')}")
        for e in n.get("counter_evidence") or []:
            if isinstance(e, dict):
                tag = f"已由 {e['resolved_by']} 消解" if e.get("resolved_by") else "未消解"
                extra.append(f"⚠ 相反实测({tag}):{e.get('evidence')}"
                             + (f"〔条件:{e.get('conditions')}〕" if e.get("conditions") else ""))
        if n.get("answered_by") and kind == "question":
            extra.append(f"answered_by={n.get('answered_by')}")
        if extra:
            lines.append("; ".join(extra))
        lines.append("")

    if dangling:
        lines.append(f"> ⚠️ 悬空 deps(图上不存在):{', '.join(sorted(dangling))} —— 先修 yaml。")
    return "\n".join(lines)


# ── CLI ──────────────────────────────────────────────────────────────────────


def main() -> int:
    ap = argparse.ArgumentParser(description="推理图谱检索 + 压平(--md)")
    ap.add_argument("--yaml", type=Path, default=_DEFAULT_YAML, help="推理图谱 yaml 路径")
    ap.add_argument("--id")
    ap.add_argument(
        "--domain", action="append", metavar="DOMAIN",
        help="按 domain 筛,可重复(--domain A --domain B = 并集;--md 时自动并进所选节点的传递前提)",
    )
    ap.add_argument("--kind", choices=["fact", "inference", "decision", "question"])
    ap.add_argument(
        "--provenance", help="fact 的来源子类型(各项目自定方言,不限定取值,见 docs/SCHEMA.md)"
    )
    ap.add_argument(
        "--status",
        help="节点状态。**不限定取值**——各项目可用 config.status_values_by_kind 定义方言"
             "(如 proven/refuted)。这里曾硬编码通用词表,结果 --status proven 在所有方言图上"
             "直接被 argparse 拒掉,整个开关形同虚设;--kind/--provenance 从来就没限定,是这处漏了。",
    )
    ap.add_argument("--search", help="关键词，命中 title/statement（大小写不敏感）")
    ap.add_argument("--deps-of", metavar="ID", help="列该节点直接依赖的节点")
    ap.add_argument("--dependents-of", metavar="ID", help="列直接依赖该节点的节点（反向）")
    ap.add_argument("--show", metavar="ID", help="单节点全文 + 证据")
    ap.add_argument("--stats", action="store_true", help="各 domain/kind/provenance 计数")
    ap.add_argument(
        "--md", action="store_true",
        help="压平导出:整图(或过滤子图 + 其全部传递前提)→ 自包含拓扑序 markdown。"
             "这是发给干活 subagent 当领域记忆的格式。"
    )
    args = ap.parse_args()

    data = _load(args.yaml)
    nodes = list(data.get("nodes", []))
    by_id = {n["id"]: n for n in nodes}

    if args.show:
        n = by_id.get(args.show)
        if not n:
            print(f"未找到节点 {args.show}", file=sys.stderr)
            return 1
        print(_show(n))
        return 0

    if args.stats:
        from collections import Counter

        for key in ("domain", "kind"):
            c = Counter(n.get(key, "?") for n in nodes)
            print(f"[{key}] " + ", ".join(f"{k}={v}" for k, v in sorted(c.items())))
        cp = Counter(
            n.get("provenance", "(未标)") for n in nodes if n.get("kind") == "fact"
        )
        print("[provenance(fact)] " + ", ".join(f"{k}={v}" for k, v in sorted(cp.items())))
        print(f"总节点={len(nodes)}")
        return 0

    if args.deps_of:
        n = by_id.get(args.deps_of)
        if not n:
            print(f"未找到节点 {args.deps_of}", file=sys.stderr)
            return 1
        for dep_id in n.get("deps", []) or []:
            d = by_id.get(dep_id)
            print(_line(d) if d else f"{dep_id:<5} (悬空,不存在)")
        return 0

    if args.dependents_of:
        tid = args.dependents_of
        hits = [n for n in nodes if tid in (n.get("deps", []) or [])]
        for n in hits:
            print(_line(n))
        if not hits:
            print(f"(无节点依赖 {tid})")
        return 0

    # 过滤
    res = nodes
    if args.id:
        res = [n for n in res if n["id"] == args.id]
    if args.domain:
        wanted = set(args.domain)
        res = [n for n in res if n.get("domain") in wanted]
    if args.kind:
        res = [n for n in res if n.get("kind") == args.kind]
    if args.provenance:
        res = [n for n in res if n.get("provenance") == args.provenance]
    if args.status:
        res = [n for n in res if n.get("status") == args.status]
    if args.search:
        kw = args.search.lower()
        res = [
            n
            for n in res
            if kw in (n.get("title", "") or "").lower()
            or kw in (n.get("statement", "") or "").lower()
        ]

    if args.md:
        print(_flatten(data, res, by_id, args.yaml))
        return 0

    for n in res:
        print(_line(n))
    if not res:
        print("(无命中)")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
