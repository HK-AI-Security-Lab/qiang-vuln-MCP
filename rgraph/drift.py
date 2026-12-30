"""Code Anchor Drift Detection & Stale Propagation Engine (`rgraph check-drift`).

Solves cross-version knowledge staleness when auditing evolving repositories:
  1. Parses `file:line_start-line_end` (including multi-range `a.cpp:10-20,45-60; b.cpp:88`)
     anchors from node `evidence` strings and resolves relative/suffix/basename paths in `--repo`.
  2. Computes compact cryptographic snippet locks `(snippet_sha256, line_count, head_line)` stored
     in Git-friendly `anchors.lock.json` and SQLite `node_anchors` (zero hash clutter in YAML).
  3. Distinguishes benign line-number shifts (`shifted` — identical normalized code block relocated
     at new lines, auto-fixable via `--relocate-yaml`) from true code changes (`stale`: `modified`,
     `missing_file`, `out_of_range`).
  4. Propagates `stale` along reverse DAG edges (`upstream_stale` blast radius), downgrades stale
     shields in `TheHive` Markdown slices, and optionally downgrades YAML statuses transactionally
     via `--downgrade-yaml`.
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
import time
from pathlib import Path
from typing import Any

import yaml

from .skill_bridge import DEFAULT_SKILL_ROOT, validate_yaml
from .store import load_layered_graph

_CODE_EXTS = (
    ".cpp", ".cc", ".c", ".cxx", ".h", ".hpp", ".inl", ".gn", ".gni", ".json", ".cfg", ".idl",
    ".java", ".kt", ".go", ".py", ".rs", ".ts", ".tsx", ".js", ".jsx", ".rb", ".php", ".cs", ".swift",
)
_EXT_ALT = "|".join(e.lstrip(".") for e in _CODE_EXTS)

# Matches paths like `foo/bar.cpp:10-25,40-55` or `OrderController.java:12-30` or `handler.go:88`
_ANCHOR_WITH_LINES_RE = re.compile(
    rf"(?P<path>[A-Za-z0-9_./\\\-]+\.(?:{_EXT_ALT}))"
    r":(?P<ranges>\d+(?:-\d+)?(?:,\d+(?:-\d+)?)*)"
)
# Fallback for file-only evidence without `:line`
_FILE_ONLY_RE = re.compile(
    rf"(?P<path>[A-Za-z0-9_./\\\-]+\.(?:{_EXT_ALT}))"
)
_SKIP_DIRS = {".git", "__pycache__", "node_modules", "out", "build", ".idea", ".vscode"}


def normalize_snippet_lines(lines: list[str]) -> list[str]:
    """Normalize trailing whitespace and line endings while preserving indentation & tokens."""
    return [ln.rstrip() for ln in lines]


def compute_snippet_hash(lines: list[str]) -> str:
    norm = "\n".join(normalize_snippet_lines(lines))
    return hashlib.sha256(norm.encode("utf-8")).hexdigest()


def parse_evidence_anchors(evidence: str | None) -> list[dict[str, Any]]:
    """Extract ordered code anchors `{raw_path, line_start, line_end}` from a node evidence string."""
    if not evidence:
        return []
    ev = str(evidence).strip()
    anchors: list[dict[str, Any]] = []
    seen: set[tuple[str, int, int]] = set()

    for m in _ANCHOR_WITH_LINES_RE.finditer(ev):
        raw_path = m.group("path").replace("\\", "/").lstrip("./")
        ranges_str = m.group("ranges")
        for part in ranges_str.split(","):
            part = part.strip()
            if not part:
                continue
            if "-" in part:
                s_str, e_str = part.split("-", 1)
                ls, le = int(s_str), int(e_str)
            else:
                ls = le = int(part)
            if le < ls:
                ls, le = le, ls
            key = (raw_path, ls, le)
            if key not in seen:
                seen.add(key)
                anchors.append({
                    "raw_path": raw_path,
                    "line_start": ls,
                    "line_end": le,
                })

    if not anchors:
        for m in _FILE_ONLY_RE.finditer(ev):
            raw_path = m.group("path").replace("\\", "/").lstrip("./")
            key = (raw_path, 0, 0)
            if key not in seen:
                seen.add(key)
                anchors.append({
                    "raw_path": raw_path,
                    "line_start": 0,
                    "line_end": 0,
                })
    return anchors


class RepoFileIndex:
    """Fast O(1) relative-path, suffix-path, and non-test basename resolver for large C++ repos."""

    def __init__(self, repo_root: str | Path) -> None:
        self.root = Path(repo_root).resolve()
        self._rel_map: dict[str, Path] = {}
        self._by_name: dict[str, list[str]] = {}
        self._line_cache: dict[str, list[str]] = {}
        self._build_index()

    def _build_index(self) -> None:
        if not self.root.exists():
            return
        for dirpath, dirnames, filenames in os.walk(self.root):
            dirnames[:] = [d for d in dirnames if d not in _SKIP_DIRS]
            dp = Path(dirpath)
            for fn in filenames:
                if not fn.endswith(_CODE_EXTS):
                    continue
                full = dp / fn
                rel = full.relative_to(self.root).as_posix()
                self._rel_map[rel] = full
                self._by_name.setdefault(fn, []).append(rel)

    def resolve(self, raw_path: str) -> str | None:
        """Resolve an evidence path (exact relative, suffix subpath, or basename) to repo rel_path."""
        norm = raw_path.replace("\\", "/").lstrip("./")
        if norm in self._rel_map:
            return norm

        basename = norm.rsplit("/", 1)[-1]
        candidates = self._by_name.get(basename) or []
        if not candidates:
            return None

        if "/" in norm:
            suffix = "/" + norm
            suf_hits = [c for c in candidates if c.endswith(norm) or ("/" + c).endswith(suffix)]
            non_test = [c for c in suf_hits if "/test/" not in f"/{c.lower()}" and "unittest" not in c.lower()]
            if len(non_test) == 1:
                return non_test[0]
            if len(suf_hits) == 1:
                return suf_hits[0]
            if non_test:
                return sorted(non_test, key=len)[0]

        non_test_all = [c for c in candidates if "/test/" not in f"/{c.lower()}" and "unittest" not in c.lower()]
        if len(non_test_all) == 1:
            return non_test_all[0]
        if len(candidates) == 1:
            return candidates[0]
        if non_test_all:
            return sorted(non_test_all, key=len)[0]
        return None

    def read_lines(self, rel_path: str) -> list[str] | None:
        if rel_path in self._line_cache:
            return self._line_cache[rel_path]
        p = self._rel_map.get(rel_path)
        if p is None or not p.exists():
            return None
        lines = p.read_text(encoding="utf-8", errors="replace").splitlines()
        self._line_cache[rel_path] = lines
        return lines


def relocate_shifted_block(
    file_lines: list[str],
    expected_sha256: str,
    line_count: int,
    head_line: str,
) -> tuple[int, int] | None:
    """Locate an identical `line_count` code block elsewhere in `file_lines` in O(N) time."""
    if line_count <= 0 or line_count > len(file_lines):
        return None
    norm_all = normalize_snippet_lines(file_lines)
    target_head = head_line.rstrip()
    limit = len(norm_all) - line_count
    for idx in range(limit + 1):
        if norm_all[idx] == target_head:
            cand_hash = hashlib.sha256("\n".join(norm_all[idx : idx + line_count]).encode("utf-8")).hexdigest()
            if cand_hash == expected_sha256:
                return (idx + 1, idx + line_count)
    return None


def build_anchor_locks(
    graph_yaml_path: str | Path,
    repo_root: str | Path,
) -> dict[str, Any]:
    """Extract and lock cryptographic snippet hashes for all repo-resolvable node anchors."""
    yp = Path(graph_yaml_path).resolve()
    merged, _ = load_layered_graph(yp)
    idx = RepoFileIndex(repo_root)
    now = time.strftime("%Y-%m-%dT%H:%M:%S%z")

    locked_nodes: dict[str, list[dict[str, Any]]] = {}
    unresolved_l2: list[dict[str, Any]] = []
    total_anchors = 0

    for node in merged.get("nodes") or []:
        nid = str(node["id"])
        layer = str(node.get("layer") or "L2")
        parsed = parse_evidence_anchors(node.get("evidence"))
        if not parsed:
            continue

        node_locks: list[dict[str, Any]] = []
        for a_idx, anc in enumerate(parsed):
            rel = idx.resolve(anc["raw_path"])
            if rel is None:
                # External platform headers on L0/L1 (e.g. c_utils/refbase.h) live outside L2 repo_root
                if layer in ("L0", "L1"):
                    continue
                unresolved_l2.append({
                    "node_id": nid,
                    "raw_path": anc["raw_path"],
                    "line_start": anc["line_start"],
                    "line_end": anc["line_end"],
                    "reason": "missing_file",
                })
                continue

            lines = idx.read_lines(rel) or []
            ls, le = int(anc["line_start"]), int(anc["line_end"])
            if ls == 0 and le == 0:
                slice_lines = lines
                actual_ls, actual_le = (1, len(lines)) if lines else (0, 0)
            else:
                if ls < 1 or le > len(lines):
                    unresolved_l2.append({
                        "node_id": nid,
                        "raw_path": anc["raw_path"],
                        "resolved_path": rel,
                        "line_start": ls,
                        "line_end": le,
                        "file_lines": len(lines),
                        "reason": "out_of_range",
                    })
                    continue
                slice_lines = lines[ls - 1 : le]
                actual_ls, actual_le = ls, le

            sha = compute_snippet_hash(slice_lines)
            head = slice_lines[0].rstrip() if slice_lines else ""
            node_locks.append({
                "anchor_idx": a_idx,
                "raw_path": anc["raw_path"],
                "rel_path": rel,
                "line_start": ls,
                "line_end": le,
                "snippet_sha256": sha,
                "line_count": len(slice_lines) if (ls > 0 or le > 0) else 0,
                "head_line": head[:240],
                "locked_file_lines": len(lines),
                "locked_at": now,
                "actual_range": f"{actual_ls}-{actual_le}",
            })
            total_anchors += 1

        if node_locks:
            locked_nodes[nid] = node_locks

    return {
        "lock_version": 1,
        "locked_at": now,
        "graph_yaml": yp.name,
        "repo_root": str(Path(repo_root).resolve()),
        "locked_node_count": len(locked_nodes),
        "locked_anchor_count": total_anchors,
        "unresolved_on_lock": unresolved_l2,
        "nodes": locked_nodes,
    }


def _propagate_downstream_stale(
    nodes: list[dict[str, Any]],
    direct_status: dict[str, str],
    direct_notes: dict[str, str],
) -> tuple[dict[str, str], dict[str, str], dict[str, list[str]]]:
    """Propagate `stale` along reverse `deps` edges to compute `upstream_stale` blast radius."""
    rev: dict[str, list[str]] = {str(n["id"]): [] for n in nodes}
    for n in nodes:
        nid = str(n["id"])
        for dep in n.get("deps") or []:
            dep_s = str(dep)
            if dep_s in rev:
                rev[dep_s].append(nid)

    final_status = dict(direct_status)
    final_notes = dict(direct_notes)
    blast_map: dict[str, list[str]] = {}

    for nid, st in list(direct_status.items()):
        if st != "stale":
            continue
        impacted: list[str] = []
        stack = list(rev.get(nid, []))
        seen: set[str] = set()
        while stack:
            cur = stack.pop()
            if cur in seen:
                continue
            seen.add(cur)
            impacted.append(cur)
            stack.extend(rev.get(cur, []))
            if final_status.get(cur) not in ("stale",):
                final_status[cur] = "upstream_stale"
                prev = final_notes.get(cur) or ""
                tag = f"上游依赖 {nid} 锚点漂移"
                final_notes[cur] = f"{prev}; {tag}".lstrip("; ") if tag not in prev else prev
        blast_map[nid] = sorted(impacted)

    return final_status, final_notes, blast_map


def check_anchor_drift(
    graph_yaml_path: str | Path,
    repo_root: str | Path,
    *,
    lock_data: dict[str, Any] | None = None,
    lock_file_path: str | Path | None = None,
    sqlite_db_path: str | Path | None = None,
    repo_id: str | None = None,
    relocate_yaml: bool = False,
    downgrade_yaml: bool = False,
    skill_root: Path = DEFAULT_SKILL_ROOT,
) -> dict[str, Any]:
    """Verify locked code anchors against current `--repo` working tree and propagate `stale`."""
    yp = Path(graph_yaml_path).resolve()
    merged, chain = load_layered_graph(yp)
    nodes = list(merged.get("nodes") or [])
    idx = RepoFileIndex(repo_root)
    now = time.strftime("%Y-%m-%dT%H:%M:%S%z")

    # Load lock baseline from explicit dict, lock_file_path, or SQLite DB
    effective_lock: dict[str, list[dict[str, Any]]] = {}
    if lock_data and isinstance(lock_data.get("nodes"), dict):
        effective_lock = lock_data["nodes"]
    elif lock_file_path and Path(lock_file_path).exists():
        raw_lf = json.loads(Path(lock_file_path).read_text(encoding="utf-8"))
        effective_lock = raw_lf.get("nodes") or {}
    elif sqlite_db_path and Path(sqlite_db_path).exists():
        from .sqlite_store import SQLiteGraphStore

        effective_lock = SQLiteGraphStore(sqlite_db_path).load_anchor_locks(repo_id=repo_id)

    anchor_results: list[dict[str, Any]] = []
    direct_status: dict[str, str] = {}
    direct_notes: dict[str, str] = {}
    relocations: list[dict[str, Any]] = []

    for node in nodes:
        nid = str(node["id"])
        layer = str(node.get("layer") or "L2")
        locked_list = effective_lock.get(nid)

        # Even if a node wasn't previously locked, check if an L2 evidence path points to a missing/OOR file!
        if not locked_list:
            parsed = parse_evidence_anchors(node.get("evidence"))
            if not parsed or layer in ("L0", "L1"):
                direct_status[nid] = "unanchored"
                direct_notes[nid] = ""
                continue
            bad_reasons: list[str] = []
            has_valid = False
            for a_idx, anc in enumerate(parsed):
                rel = idx.resolve(anc["raw_path"])
                if rel is None:
                    bad_reasons.append(f"{anc['raw_path']} 文件不存在")
                    anchor_results.append({
                        "node_id": nid,
                        "anchor_idx": a_idx,
                        "rel_path": anc["raw_path"],
                        "line_start": anc["line_start"],
                        "line_end": anc["line_end"],
                        "anchor_state": "missing_file",
                    })
                    continue
                flines = idx.read_lines(rel) or []
                ls, le = int(anc["line_start"]), int(anc["line_end"])
                if ls > 0 and (ls < 1 or le > len(flines)):
                    bad_reasons.append(f"{rel}:{ls}-{le} 越界(当前共{len(flines)}行)")
                    anchor_results.append({
                        "node_id": nid,
                        "anchor_idx": a_idx,
                        "rel_path": rel,
                        "line_start": ls,
                        "line_end": le,
                        "anchor_state": "out_of_range",
                    })
                else:
                    has_valid = True
            if bad_reasons:
                direct_status[nid] = "stale"
                direct_notes[nid] = "; ".join(bad_reasons)
            else:
                direct_status[nid] = "unanchored" if not has_valid else "unanchored"
                direct_notes[nid] = ""
            continue

        states_for_node: list[str] = []
        notes_for_node: list[str] = []
        for lk in locked_list:
            a_idx = int(lk.get("anchor_idx") or 0)
            rel = str(lk.get("rel_path") or lk.get("raw_path") or "")
            resolved = idx.resolve(rel) or idx.resolve(str(lk.get("raw_path") or rel))
            ls = int(lk.get("line_start") or 0)
            le = int(lk.get("line_end") or 0)
            exp_sha = str(lk.get("snippet_sha256") or "")
            lcnt = int(lk.get("line_count") or 0)
            head = str(lk.get("head_line") or "")

            if resolved is None:
                st = "missing_file"
                notes_for_node.append(f"{rel} 文件已被删除或重命名")
                anchor_results.append({
                    **lk,
                    "node_id": nid,
                    "anchor_state": st,
                    "checked_at": now,
                    "relocated_start": None,
                    "relocated_end": None,
                })
                states_for_node.append(st)
                continue

            flines = idx.read_lines(resolved) or []
            if ls == 0 and le == 0:
                cur_sha = compute_snippet_hash(flines)
                st = "ok" if cur_sha == exp_sha else "modified"
                if st == "modified":
                    notes_for_node.append(f"{resolved} 全文件哈希已变更")
                anchor_results.append({
                    **lk,
                    "node_id": nid,
                    "rel_path": resolved,
                    "anchor_state": st,
                    "current_sha256": cur_sha,
                    "checked_at": now,
                    "relocated_start": None,
                    "relocated_end": None,
                })
                states_for_node.append(st)
                continue

            if ls >= 1 and le <= len(flines):
                cur_sha = compute_snippet_hash(flines[ls - 1 : le])
                if cur_sha == exp_sha:
                    anchor_results.append({
                        **lk,
                        "node_id": nid,
                        "rel_path": resolved,
                        "anchor_state": "ok",
                        "current_sha256": cur_sha,
                        "checked_at": now,
                        "relocated_start": ls,
                        "relocated_end": le,
                    })
                    states_for_node.append("ok")
                    continue

            # Exact range did not match (or was out of range) -> check if block shifted cleanly!
            reloc = relocate_shifted_block(flines, exp_sha, lcnt, head)
            if reloc is not None:
                ns, ne = reloc
                delta = ns - ls
                notes_for_node.append(f"{resolved}:{ls}-{le} 代码未改但平移至 {ns}-{ne} ({delta:+d}行)")
                relocations.append({
                    "node_id": nid,
                    "raw_path": lk.get("raw_path") or resolved,
                    "rel_path": resolved,
                    "old_start": ls,
                    "old_end": le,
                    "new_start": ns,
                    "new_end": ne,
                    "delta": delta,
                })
                anchor_results.append({
                    **lk,
                    "node_id": nid,
                    "rel_path": resolved,
                    "anchor_state": "shifted",
                    "current_sha256": exp_sha,
                    "checked_at": now,
                    "relocated_start": ns,
                    "relocated_end": ne,
                })
                states_for_node.append("shifted")
            else:
                st = "out_of_range" if (ls < 1 or le > len(flines)) else "modified"
                notes_for_node.append(
                    f"{resolved}:{ls}-{le} {'行号越界' if st == 'out_of_range' else '锚定代码片段内容已发生实质变更'}"
                )
                anchor_results.append({
                    **lk,
                    "node_id": nid,
                    "rel_path": resolved,
                    "anchor_state": st,
                    "checked_at": now,
                    "relocated_start": None,
                    "relocated_end": None,
                })
                states_for_node.append(st)

        if any(s in ("modified", "missing_file", "out_of_range") for s in states_for_node):
            direct_status[nid] = "stale"
        elif any(s == "shifted" for s in states_for_node):
            direct_status[nid] = "shifted"
        elif any(s == "ok" for s in states_for_node):
            direct_status[nid] = "ok"
        else:
            direct_status[nid] = "unanchored"
        direct_notes[nid] = "; ".join(notes_for_node)

    final_status, final_notes, blast_map = _propagate_downstream_stale(nodes, direct_status, direct_notes)

    stale_nodes = [nid for nid, st in final_status.items() if st == "stale"]
    upstream_stale_nodes = [nid for nid, st in final_status.items() if st == "upstream_stale"]
    shifted_nodes = [nid for nid, st in final_status.items() if st == "shifted"]
    ok_nodes = [nid for nid, st in final_status.items() if st == "ok"]

    yaml_actions_applied: dict[str, Any] = {"relocated_nodes": [], "downgraded_nodes": []}
    if (relocate_yaml and relocations) or (downgrade_yaml and (stale_nodes or upstream_stale_nodes)):
        yaml_actions_applied = _apply_drift_updates_to_yaml(
            root_yaml=yp,
            chain=chain,
            relocations=relocations if relocate_yaml else [],
            stale_ids=set(stale_nodes) if downgrade_yaml else set(),
            upstream_stale_ids=set(upstream_stale_nodes) if downgrade_yaml else set(),
            notes_by_id=final_notes,
            skill_root=skill_root,
        )
        if relocate_yaml and relocations and lock_file_path:
            refreshed = build_anchor_locks(yp, repo_root)
            Path(lock_file_path).write_text(
                json.dumps(refreshed, ensure_ascii=False, indent=2), encoding="utf-8"
            )

    if sqlite_db_path and Path(sqlite_db_path).exists():
        from .sqlite_store import SQLiteGraphStore

        db = SQLiteGraphStore(sqlite_db_path)
        if yaml_actions_applied["relocated_nodes"] or yaml_actions_applied["downgraded_nodes"]:
            eff_repo = repo_id or (db.list_repo_ids()[0] if db.list_repo_ids() else "target")
            db.compile_from_yaml(eff_repo, yp)
        db.save_drift_results(
            repo_id=repo_id,
            anchor_rows=anchor_results,
            node_drift_status=final_status,
            node_drift_notes=final_notes,
        )

    return {
        "checked_at": now,
        "graph_yaml": str(yp),
        "repo_root": str(Path(repo_root).resolve()),
        "summary": {
            "total_nodes": len(nodes),
            "ok": len(ok_nodes),
            "shifted": len(shifted_nodes),
            "stale": len(stale_nodes),
            "upstream_stale": len(upstream_stale_nodes),
            "unanchored": sum(1 for st in final_status.values() if st == "unanchored"),
        },
        "stale_nodes": [
            {
                "node_id": nid,
                "note": final_notes.get(nid, ""),
                "downstream_blast_radius": blast_map.get(nid, []),
            }
            for nid in stale_nodes
        ],
        "upstream_stale_nodes": [
            {"node_id": nid, "note": final_notes.get(nid, "")}
            for nid in upstream_stale_nodes
        ],
        "shifted_nodes": relocations,
        "yaml_updates": yaml_actions_applied,
    }


def _apply_drift_updates_to_yaml(
    *,
    root_yaml: Path,
    chain: list[dict[str, Any]],
    relocations: list[dict[str, Any]],
    stale_ids: set[str],
    upstream_stale_ids: set[str],
    notes_by_id: dict[str, str],
    skill_root: Path,
) -> dict[str, Any]:
    """Transactionally update shifted line numbers and/or downgrade stale `verified` nodes in YAML."""
    layer_paths = [Path(item["path"]).resolve() for item in chain]
    originals = {p: p.read_text(encoding="utf-8") for p in layer_paths}
    docs = {p: yaml.safe_load(txt) or {} for p, txt in originals.items()}

    reloc_by_node: dict[str, list[dict[str, Any]]] = {}
    for r in relocations:
        reloc_by_node.setdefault(str(r["node_id"]), []).append(r)

    relocated_nodes: list[str] = []
    downgraded_nodes: list[str] = []

    for p, doc in docs.items():
        for n in doc.get("nodes") or []:
            if not isinstance(n, dict) or "id" not in n:
                continue
            nid = str(n["id"])

            if nid in reloc_by_node and n.get("evidence"):
                ev = str(n["evidence"])
                changed_ev = False
                for r in reloc_by_node[nid]:
                    old_tok = f"{r['old_start']}-{r['old_end']}" if r["old_start"] != r["old_end"] else f"{r['old_start']}"
                    new_tok = f"{r['new_start']}-{r['new_end']}" if r["new_start"] != r["new_end"] else f"{r['new_start']}"
                    if old_tok in ev and old_tok != new_tok:
                        ev = ev.replace(old_tok, new_tok, 1)
                        changed_ev = True
                if changed_ev:
                    n["evidence"] = ev
                    relocated_nodes.append(nid)

            if nid in stale_ids and n.get("kind") in ("fact", "inference"):
                n["drift_status"] = "stale"
                n["drift_note"] = notes_by_id.get(nid, "")
                if n.get("status") in ("verified", "proven"):
                    n["status"] = "unverified"
                    n.pop("basis", None)
                    downgraded_nodes.append(nid)
            elif nid in upstream_stale_ids and n.get("kind") == "inference":
                n["drift_status"] = "upstream_stale"
                n["drift_note"] = notes_by_id.get(nid, "")
                if n.get("status") in ("verified", "proven"):
                    n["status"] = "conditional"
                    n.pop("basis", None)
                    downgraded_nodes.append(nid)

    if not relocated_nodes and not downgraded_nodes:
        return {"relocated_nodes": [], "downgraded_nodes": []}

    today = time.strftime("%Y-%m-%d")
    try:
        for p, doc in docs.items():
            new_txt = yaml.safe_dump(doc, allow_unicode=True, sort_keys=False)
            if new_txt != originals[p]:
                cl = doc.setdefault("changelog", [])
                cl.insert(0, {
                    "date": today,
                    "change": (
                        f"代码锚点漂移自动同步: 重定位 {len(relocated_nodes)} 个平移节点, "
                        f"降级 {len(downgraded_nodes)} 个漂移失效节点。"
                    ),
                })
                p.write_text(yaml.safe_dump(doc, allow_unicode=True, sort_keys=False), encoding="utf-8")

        merged_check, _ = load_layered_graph(root_yaml, strip_layer_meta=True)
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as tf:
            yaml.safe_dump(merged_check, tf, allow_unicode=True, sort_keys=False)
            tmp_path = Path(tf.name)
        try:
            errs = validate_yaml(tmp_path, skill_root=skill_root)
        finally:
            tmp_path.unlink(missing_ok=True)
        if errs:
            raise ValueError("漂移降级后 rg_validate 校验未通过，已回滚: " + "; ".join(errs))
    except Exception:
        for p, orig_txt in originals.items():
            p.write_text(orig_txt, encoding="utf-8")
        raise

    return {
        "relocated_nodes": relocated_nodes,
        "downgraded_nodes": downgraded_nodes,
    }
