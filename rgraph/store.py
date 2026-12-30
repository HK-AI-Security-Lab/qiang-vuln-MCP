"""GraphStore protocol, multi-layer YAML inheritance loader (L0->L1->L2), and YAMLGraphStore.

Supports both standalone single-file reasoning graphs and multi-repo layered inheritance
via top-level ``extends: ["../common/rg-platform-ohos-sa.yaml"]`` declarations:
  - L0 (Core Security Axioms): universal cross-language / cross-OS security principles
  - L1 (Platform / Framework Base): reusable across all repos in an ecosystem (e.g. OpenHarmony SA)
  - L2 (Repository-Specific Facts & Hypotheses): isolated per target repository; never inherited across repos
"""

from __future__ import annotations

import copy
import fnmatch
import json
from pathlib import Path
from typing import Any, Iterable, Protocol, runtime_checkable

import yaml


@runtime_checkable
class GraphStore(Protocol):
    """Storage-agnostic read/query interface for Domain Reasoning Graphs."""

    def resolve_domains(
        self,
        repo_id: str,
        file_paths: Iterable[str],
        symbols: Iterable[str] = (),
        attack_class: str | None = None,
    ) -> list[str]:
        """Deterministically route file paths / symbols / attack_class to domain names."""

    def export_topological_slice(
        self,
        repo_id: str,
        domains: Iterable[str] | None = None,
        seed_node_ids: Iterable[str] | None = None,
        statuses: Iterable[str] | None = None,
        max_nodes: int = 80,
    ) -> str:
        """Compute transitive premise closure (deps) and render topological Markdown."""

    def retrieve_ranked_slice(
        self,
        repo_id: str,
        *,
        stage: str = "hunt",
        query: str = "",
        file_paths: Iterable[str] = (),
        symbols: Iterable[str] = (),
        attack_class: str | None = None,
        source_root: str | Path | None = None,
        focus_lines: tuple[int, int] | None = None,
        max_nodes: int = 45,
        max_chars: int = 12000,
    ) -> dict[str, Any]:
        """Stage-aware multi-path symbol/anchor/FTS5 recall + greedy closure knapsack packing."""

    def list_unverified_assertions(
        self,
        repo_id: str,
        domains: Iterable[str] | None = None,
    ) -> list[dict[str, Any]]:
        """List unverified/conditional inference assertions for audit task generation."""

    def get_impacted_downstream(self, repo_id: str, node_id: str) -> list[str]:
        """Return all transitively dependent downstream node IDs along reverse deps."""

    def list_repo_ids(self) -> list[str]:
        return list(self._graphs.keys())

    def get_node(self, repo_id: str, node_id: str) -> dict[str, Any] | None:
        """Fetch a single node dictionary by ID."""

    def stats(self, repo_id: str) -> dict[str, Any]:
        """Return node/edge/domain/layer summary counts."""


def load_layered_graph(
    yaml_path: str | Path,
    *,
    strip_layer_meta: bool = False,
) -> tuple[dict[str, Any], list[dict[str, Any]]]:
    """Recursively load a reasoning graph YAML and its ``extends`` base layers.

    Returns ``(merged_graph_dict, layer_chain_metadata)`` in base-first order (e.g. L0 -> L1 -> L2).
    Child nodes with the same ``id`` override parent definitions.
    """
    visited: set[Path] = set()
    layer_chain: list[dict[str, Any]] = []

    def _load_rec(p: Path) -> list[tuple[Path, dict[str, Any]]]:
        rp = p.resolve()
        if rp in visited:
            raise ValueError(f"Cyclic extends detected in reasoning graph chain at: {rp}")
        if not rp.exists():
            raise FileNotFoundError(f"Extended reasoning graph not found: {rp}")
        visited.add(rp)
        raw = yaml.safe_load(rp.read_text(encoding="utf-8")) or {}
        if not isinstance(raw, dict) or not isinstance(raw.get("nodes"), list):
            raise ValueError(f"Invalid reasoning graph YAML: {rp}")

        chain: list[tuple[Path, dict[str, Any]]] = []
        for parent_rel in raw.get("extends") or []:
            parent_path = (rp.parent / str(parent_rel)).resolve()
            chain.extend(_load_rec(parent_path))
        chain.append((rp, raw))
        return chain

    root_path = Path(yaml_path).resolve()
    ordered_layers = _load_rec(root_path)

    merged_nodes_by_id: dict[str, dict[str, Any]] = {}
    merged_node_order: list[str] = []
    merged_cfg: dict[str, Any] = {}
    merged_changelog: list[dict[str, Any]] = []

    for lp, ldata in ordered_layers:
        default_layer = str(ldata.get("layer") or ("L2" if lp == root_path else "L1"))
        inheritable = bool(ldata.get("inheritable", default_layer in ("L0", "L1")))
        node_list = ldata.get("nodes") or []
        layer_chain.append({
            "layer": default_layer,
            "file": lp.name,
            "path": str(lp),
            "title": str(ldata.get("title") or lp.stem),
            "inheritable": inheritable,
            "node_count": len(node_list),
        })

        cfg = ldata.get("config") or {}
        for ck, cv in cfg.items():
            if isinstance(cv, list):
                prev = merged_cfg.get(ck) or []
                merged_cfg[ck] = list(dict.fromkeys([*prev, *cv]))
            elif isinstance(cv, dict):
                merged_cfg[ck] = {**(merged_cfg.get(ck) or {}), **cv}
            else:
                merged_cfg[ck] = cv

        for raw_node in node_list:
            if not isinstance(raw_node, dict) or "id" not in raw_node:
                continue
            node = copy.deepcopy(raw_node)
            nid = str(node["id"])
            if not strip_layer_meta:
                node.setdefault("layer", default_layer)
                node.setdefault("source_graph", lp.name)
            else:
                node.pop("layer", None)
                node.pop("source_graph", None)
                node.pop("role", None)
                node.pop("drift_status", None)
                node.pop("drift_note", None)
            if nid not in merged_nodes_by_id:
                merged_node_order.append(nid)
            merged_nodes_by_id[nid] = node

        for ch in ldata.get("changelog") or []:
            if isinstance(ch, dict) and ch not in merged_changelog:
                merged_changelog.append(copy.deepcopy(ch))

    _, leaf_data = ordered_layers[-1]
    merged: dict[str, Any] = {}
    if leaf_data.get("review"):
        merged["review"] = copy.deepcopy(leaf_data["review"])
    merged["version"] = leaf_data.get("version", 1)
    merged["title"] = leaf_data.get("title", root_path.stem)
    if not strip_layer_meta and leaf_data.get("layer"):
        merged["layer"] = leaf_data["layer"]
    if leaf_data.get("scope"):
        merged["scope"] = copy.deepcopy(leaf_data["scope"])
    if merged_cfg:
        merged["config"] = merged_cfg
    merged["nodes"] = [merged_nodes_by_id[nid] for nid in merged_node_order]
    merged["changelog"] = merged_changelog or [{"date": "2026-12-29", "change": "Compiled layered graph."}]
    return merged, layer_chain


class DomainRouter:
    """Deterministic O(R) file-path, symbol & attack_class router backed by domain_routes.json."""

    def __init__(self, config: dict[str, Any] | None = None) -> None:
        cfg = config or {}
        self.default_domains: list[str] = list(cfg.get("default_domains") or [])
        self.fallback_domains: list[str] = list(cfg.get("fallback_domains") or self.default_domains)
        self.attack_class_domains: dict[str, list[str]] = dict(cfg.get("attack_class_domains") or {})
        self.routes: list[dict[str, Any]] = list(cfg.get("routes") or [])
        self.raw_config: dict[str, Any] = dict(cfg)

    @classmethod
    def from_file(cls, path: str | Path | None) -> "DomainRouter":
        if not path:
            return cls()
        p = Path(path)
        if not p.exists():
            return cls()
        data = json.loads(p.read_text(encoding="utf-8"))
        return cls(data)

    def _base_domains_for_attack_class(self, attack_class: str | None) -> list[str]:
        if not attack_class or not self.attack_class_domains:
            return self.default_domains
        ac = attack_class.strip().lower()
        if ac in self.attack_class_domains:
            return list(self.attack_class_domains[ac])
        for pat, doms in self.attack_class_domains.items():
            if pat in ac or fnmatch.fnmatch(ac, pat):
                return list(doms)
        return self.default_domains

    def resolve(
        self,
        file_paths: Iterable[str],
        symbols: Iterable[str] = (),
        attack_class: str | None = None,
    ) -> list[str]:
        norm_files = [str(f).replace("\\", "/").lstrip("./") for f in file_paths if f]
        sym_set = {str(s) for s in symbols if s}
        matched: list[str] = []

        def _add(doms: Iterable[str]) -> None:
            for d in doms:
                if d and d not in matched:
                    matched.append(d)

        _add(self._base_domains_for_attack_class(attack_class))

        specific_hit = False
        for rule in self.routes:
            globs = rule.get("path_globs") or []
            rule_syms = set(rule.get("symbols") or [])
            hit = False
            for nf in norm_files:
                basename = nf.rsplit("/", 1)[-1]
                for g in globs:
                    if fnmatch.fnmatch(nf, g) or fnmatch.fnmatch(basename, g):
                        hit = True
                        break
                if hit:
                    break
            if not hit and rule_syms and (sym_set & rule_syms):
                hit = True
            if hit:
                specific_hit = True
                _add(rule.get("domains") or [])

        if not specific_hit:
            _add(self.fallback_domains)
        return matched


def format_topological_markdown(
    *,
    title: str,
    source_label: str,
    scope_question: str | None,
    ordered_ids: list[str],
    by_id: dict[str, dict[str, Any]],
    truncated_count: int = 0,
) -> str:
    """Shared deterministic Markdown renderer used by both YAMLGraphStore and SQLiteGraphStore."""
    if not ordered_ids:
        return ""
    kept_set = set(ordered_ids)
    lines = [
        f"# 领域推理图谱：{title}",
        f"> 本切片共 {len(ordered_ids)} 个节点（源：`{source_label}`），按拓扑序排列（L0通用公理 → L1平台底座 → L2本仓事实与待审推论）。",
        "> 状态含义：`verified`=源码已核实事实/规约；`conditional`=推导成立但压着未证前提；"
        "`unverified`=待你在当前代码路径中核实/证伪的审计断言；`retracted`=已证伪假设（防重踩）。",
    ]
    if scope_question:
        lines.append(f"> 核心问题：{scope_question}")
    if truncated_count > 0:
        lines.append(f"> 注：因节点数预算限制，已保留前 {len(ordered_ids)} 个上游及核心节点（省略 {truncated_count} 个末端节点）。")
    lines.append("")

    for nid in ordered_ids:
        n = by_id[nid]
        kind = n.get("kind", "?")
        status = n.get("status", "?")
        dom = n.get("domain", "?")
        layer = n.get("layer") or ""
        role = n.get("role") or ""
        sub = n.get("provenance") if kind == "fact" else (n.get("derivation") if kind == "inference" else "-")
        sub_str = sub or "-"
        drift_st = str(n.get("drift_status") or "")
        effective_status = "stale" if drift_st == "stale" else status
        tags = [kind, effective_status, sub_str, dom]
        if layer:
            tags.append(layer)
        if role == "benign_guard":
            tags.append("stale-guard-untrusted" if drift_st in ("stale", "upstream_stale") else "benign-guard")
        if drift_st == "upstream_stale":
            tags.append("upstream-stale")
        elif drift_st == "shifted":
            tags.append("anchor-shifted")
        hdr = f"### {nid} — {' · '.join(tags)}"
        if n.get("title"):
            hdr += f"\n标题：{n['title']}"
        lines.append(hdr)
        if drift_st == "stale":
            lines.append(
                f"⚠️ 代码锚点漂移警告 (STALE)：{n.get('drift_note') or '目标源码片段已变更'} —— "
                "原结论或良性守卫可能已失效，严禁盲信，必须重新读取当前源码核实！"
            )
        elif drift_st == "upstream_stale":
            lines.append(
                f"⚠️ 上游前提漂移警告：{n.get('drift_note') or '依赖的上游事实锚点已变更'} —— 请先复核上游前提在当前代码中是否仍成立！"
            )
        stmt = (n.get("statement") or "").strip()
        if stmt:
            lines.append(stmt)

        dep_ids = n.get("deps") or []
        if dep_ids:
            refs = []
            for d in dep_ids:
                dn = by_id.get(d)
                short = YAMLGraphStore._short_recall(dn, d)
                if dn is None:
                    refs.append(f"{d}(图上不存在)")
                elif d in kept_set:
                    refs.append(f"{d}({short})")
                else:
                    refs.append(f"{d}(未入本切片:{short})")
            lines.append("deps：" + "、".join(refs))

        meta_parts = []
        if n.get("basis"):
            meta_parts.append(f"basis={n['basis']}")
        if n.get("evidence"):
            ev_str = f"代码依据：{n['evidence']}"
            if drift_st == "shifted" and n.get("drift_note"):
                ev_str += f"（锚点行号平移提示：{n['drift_note']}）"
            meta_parts.append(ev_str)
        if meta_parts:
            lines.append("；".join(meta_parts))
        lines.append("")

    return "\n".join(lines)


class YAMLGraphStore:
    """In-memory YAML store supporting single-file and multi-layer (L0->L1->L2 extends) graphs."""

    def __init__(self) -> None:
        self._graphs: dict[str, dict[str, Any]] = {}
        self._layer_chains: dict[str, list[dict[str, Any]]] = {}
        self._yaml_paths: dict[str, Path] = {}
        self._routers: dict[str, DomainRouter] = {}

    def register(
        self,
        repo_id: str,
        yaml_path: str | Path,
        routes_path: str | Path | None = None,
    ) -> None:
        yp = Path(yaml_path)
        data, chain = load_layered_graph(yp)
        self._graphs[repo_id] = data
        self._layer_chains[repo_id] = chain
        self._yaml_paths[repo_id] = yp
        self._routers[repo_id] = DomainRouter.from_file(routes_path)

    def _get_graph(self, repo_id: str) -> tuple[dict[str, Any], dict[str, dict[str, Any]]]:
        if repo_id not in self._graphs:
            raise KeyError(f"Unknown repo_id: {repo_id!r}")
        data = self._graphs[repo_id]
        by_id = {n["id"]: n for n in data.get("nodes", []) if isinstance(n, dict) and "id" in n}
        return data, by_id

    def list_repo_ids(self) -> list[str]:
        return list(self._graphs.keys())

    def get_node(self, repo_id: str, node_id: str) -> dict[str, Any] | None:
        _, by_id = self._get_graph(repo_id)
        return by_id.get(node_id)

    def list_nodes(self, repo_id: str) -> list[dict[str, Any]]:
        data, _ = self._get_graph(repo_id)
        return list(data.get("nodes") or [])

    def get_layer_chain(self, repo_id: str) -> list[dict[str, Any]]:
        self._get_graph(repo_id)
        return list(self._layer_chains.get(repo_id) or [])

    def resolve_domains(
        self,
        repo_id: str,
        file_paths: Iterable[str],
        symbols: Iterable[str] = (),
        attack_class: str | None = None,
    ) -> list[str]:
        self._get_graph(repo_id)
        router = self._routers.get(repo_id) or DomainRouter()
        resolved = router.resolve(file_paths, symbols, attack_class=attack_class)
        if resolved:
            return resolved
        data, _ = self._get_graph(repo_id)
        seen: list[str] = []
        for n in data.get("nodes", []):
            d = n.get("domain")
            if d and d not in seen:
                seen.append(d)
        return seen

    @staticmethod
    def _topo_sort(sel_ids: set[str], by_id: dict[str, dict[str, Any]]) -> list[str]:
        order: list[str] = []
        done: set[str] = set()
        visiting: set[str] = set()

        def visit(nid: str) -> None:
            if nid in done or nid in visiting:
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

    @staticmethod
    def _short_recall(node: dict[str, Any] | None, fallback_id: str) -> str:
        if node is None:
            return f"{fallback_id}(不存在)"
        title = (node.get("title") or "").strip()
        if title:
            return title
        stmt = (node.get("statement") or "").strip().replace("\n", " ")
        return stmt[:40] + ("…" if len(stmt) > 40 else "")

    def transitive_closure(self, repo_id: str, seed_ids: Iterable[str]) -> list[str]:
        """Return topological list of seed_ids plus ALL transitive deps."""
        _, by_id = self._get_graph(repo_id)
        sel: set[str] = {nid for nid in seed_ids if nid in by_id}
        frontier = list(sel)
        while frontier:
            nid = frontier.pop()
            for dep in by_id.get(nid, {}).get("deps") or []:
                if dep in by_id and dep not in sel:
                    sel.add(dep)
                    frontier.append(dep)
        return self._topo_sort(sel, by_id)

    def export_topological_slice(
        self,
        repo_id: str,
        domains: Iterable[str] | None = None,
        seed_node_ids: Iterable[str] | None = None,
        statuses: Iterable[str] | None = None,
        max_nodes: int = 80,
    ) -> str:
        data, by_id = self._get_graph(repo_id)
        dom_set = set(domains) if domains is not None else None
        status_set = set(statuses) if statuses is not None else None
        seeds: set[str] = set()

        if seed_node_ids:
            seeds.update(nid for nid in seed_node_ids if nid in by_id)

        if dom_set is not None or not seeds:
            for nid, node in by_id.items():
                if node.get("kind") == "question":
                    # Open questions are governance backlog items, not premises injected as claims
                    continue
                if dom_set is not None and node.get("domain") not in dom_set:
                    continue
                if status_set is not None and node.get("status") not in status_set:
                    continue
                seeds.add(nid)

        if not seeds:
            return ""

        ordered_ids = self.transitive_closure(repo_id, seeds)
        truncated_count = 0
        if max_nodes > 0 and len(ordered_ids) > max_nodes:
            truncated_count = len(ordered_ids) - max_nodes
            ordered_ids = ordered_ids[:max_nodes]

        scope = data.get("scope")
        scope_q = scope.get("question") if isinstance(scope, dict) else None
        return format_topological_markdown(
            title=data.get("title") or f"{repo_id} 推理图谱",
            source_label=self._yaml_paths[repo_id].name,
            scope_question=scope_q,
            ordered_ids=ordered_ids,
            by_id=by_id,
            truncated_count=truncated_count,
        )

    def retrieve_ranked_slice(
        self,
        repo_id: str,
        *,
        stage: str = "hunt",
        query: str = "",
        file_paths: Iterable[str] = (),
        symbols: Iterable[str] = (),
        attack_class: str | None = None,
        source_root: str | Path | None = None,
        focus_lines: tuple[int, int] | None = None,
        max_nodes: int = 45,
        max_chars: int = 12000,
    ) -> dict[str, Any]:
        from .retrieval import score_and_pack_nodes

        data, _ = self._get_graph(repo_id)
        routed = self.resolve_domains(repo_id, file_paths, symbols, attack_class=attack_class)
        scope = data.get("scope")
        scope_q = scope.get("question") if isinstance(scope, dict) else None
        return score_and_pack_nodes(
            title=str(data.get("title") or f"{repo_id} 推理图谱"),
            source_label=self._yaml_paths[repo_id].name,
            scope_question=scope_q,
            nodes=list(data.get("nodes") or []),
            routed_domains=routed,
            stage=stage,
            query=query,
            file_paths=file_paths,
            symbols=symbols,
            source_root=source_root,
            focus_lines=focus_lines,
            max_nodes=max_nodes,
            max_chars=max_chars,
        )

    def list_unverified_assertions(
        self,
        repo_id: str,
        domains: Iterable[str] | None = None,
    ) -> list[dict[str, Any]]:
        data, by_id = self._get_graph(repo_id)
        dom_set = set(domains) if domains is not None else None
        results: list[dict[str, Any]] = []
        for n in data.get("nodes", []):
            if n.get("kind") != "inference":
                continue
            if n.get("status") not in {"unverified", "conditional"}:
                continue
            if dom_set is not None and n.get("domain") not in dom_set:
                continue
            closure = self.transitive_closure(repo_id, [n["id"]])
            results.append({
                "node": n,
                "premise_chain": [by_id[cid] for cid in closure if cid != n["id"]],
            })
        return results

    def get_impacted_downstream(self, repo_id: str, node_id: str) -> list[str]:
        data, by_id = self._get_graph(repo_id)
        if node_id not in by_id:
            return []
        rev: dict[str, list[str]] = {nid: [] for nid in by_id}
        for n in data.get("nodes", []):
            nid = n["id"]
            for dep in n.get("deps") or []:
                if dep in rev:
                    rev[dep].append(nid)

        impacted: set[str] = set()
        stack = list(rev.get(node_id, []))
        while stack:
            cur = stack.pop()
            if cur not in impacted:
                impacted.add(cur)
                stack.extend(rev.get(cur, []))
        return self._topo_sort(impacted, by_id)

    def stats(self, repo_id: str) -> dict[str, Any]:
        data, _ = self._get_graph(repo_id)
        by_kind: dict[str, int] = {}
        by_status: dict[str, int] = {}
        by_domain: dict[str, int] = {}
        by_layer: dict[str, int] = {}
        edges = 0
        for n in data.get("nodes", []):
            k = str(n.get("kind", "unknown"))
            s = str(n.get("status", "unknown"))
            d = str(n.get("domain", "unknown"))
            lyr = str(n.get("layer", "L2"))
            by_kind[k] = by_kind.get(k, 0) + 1
            by_status[s] = by_status.get(s, 0) + 1
            by_domain[d] = by_domain.get(d, 0) + 1
            by_layer[lyr] = by_layer.get(lyr, 0) + 1
            edges += len(n.get("deps") or [])
        return {
            "repo_id": repo_id,
            "total_nodes": len(data.get("nodes", [])),
            "total_dep_edges": edges,
            "by_layer": by_layer,
            "by_kind": by_kind,
            "by_status": by_status,
            "by_domain": by_domain,
            "layers": self._layer_chains.get(repo_id) or [],
        }


def open_graph_store(
    graph_path: str | Path,
    routes_path: str | Path | None = None,
    *,
    repo_id: str = "target",
) -> GraphStore:
    """Transparently open either a compiled SQLite (.sqlite3/.db) or YAML (.yaml/.yml) GraphStore."""
    p = Path(graph_path)
    if p.suffix.lower() in {".sqlite3", ".sqlite", ".db"}:
        from .sqlite_store import SQLiteGraphStore

        store = SQLiteGraphStore(p)
        if routes_path:
            store.set_fallback_router(repo_id, DomainRouter.from_file(routes_path))
        return store
    store_y = YAMLGraphStore()
    store_y.register(repo_id, p, routes_path)
    return store_y
