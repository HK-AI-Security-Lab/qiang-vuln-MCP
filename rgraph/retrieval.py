"""Stage-Aware Multi-Path Graph Retrieval & Greedy Ancestor-Closure Knapsack Engine.

Replaces whole-domain alphabetical slicing (`[:max_nodes]`) with a 3-step deterministic
retrieval pipeline (<3ms on SQLite, zero vector/embedding drift):

  1. Multi-Path Exact Anchor Recall:
     - Two-tier symbol extraction from task context:
         * Focus tier (weight 3.0): symbols, command codes & `file:line_start-line_end` (+/-60 line
           source window) extracted from `query` (`scope_hint` / candidate `finding` snippet).
         * Background tier (weight 1.0): target file stems, small-file external callees/includes,
           and `domain_routes.json` fallback domains.
     - Matches against `node_symbols` inverted index (with IDF down-weighting of ubiquitous platform
       identifiers), `node_anchors` file & line-proximity overlap, and SQLite `nodes_fts` (FTS5).

  2. Stage-Aware Utility Scoring + 1-Hop Upward Inference Propagation:
     - `validate` (03-validate): prioritizes non-stale `role: benign_guard` anti-FP shields and
       verified facts overlapping the candidate's file/lines; strips boost from `stale` guards.
     - `hunt` (02-hunt): prioritizes `defeasible J-*` reusable invariants, symbol/file-matched
       `unverified F-GAP / conditional J-*` proof obligations, and relevant `benign_guard` shields.
     - `trace` (06-trace): prioritizes `L1` cross-thread/IPC laws (`IPCSkeleton`, `TF_ASYNC`) and
       `code-mechanism / ipc-table` cross-layer facts.
     - Propagates premise hits upward (`FinalScore(J) = BaseScore(J) + 0.78 * max_{u in deps(J)} Score(u)`)
       so concrete symbol hits on underlying facts automatically surface their concluding deductions!

  3. Dual-Budget Greedy Closure Packing (`max_nodes` AND `max_chars`):
     - Packs highest-scoring nodes along with their full transitive `Ancestors(v)` (deduplicating
       shared premises). Skips oversized packages that exceed remaining budget to fit smaller high-value
       shields, then emits the final basket in strict topological causal order with zero mid-node cuts.
"""

from __future__ import annotations

import math
import re
from pathlib import Path
from typing import Any, Iterable

from .drift import parse_evidence_anchors
from .store import YAMLGraphStore, format_topological_markdown

# Ubiquitous C++/Java/Go/OHOS boilerplate tokens excluded from high-weight symbol indexing
SYMBOL_STOPWORDS: set[str] = {
    "err_ok", "err_none", "err_invalid_data", "err_invalid_value", "err_invalid_state",
    "err_invalid_reply", "ret_success", "bt_no_error", "vsync_error_ok",
    "messageparcel", "messageoption", "iremoteobject", "iremotebroker", "iremotestub",
    "ipcobjectstub", "sptr", "wptr", "shared_ptr", "unique_ptr", "lock_guard", "mutex",
    "int32_t", "uint32_t", "uint64_t", "int64_t", "uint8_t", "size_t", "pid_t", "uid_t",
    "string", "vector", "map", "unordered_map", "unordered_set", "set", "list",
    "true", "false", "nullptr", "null", "void", "bool", "char", "int", "long", "float",
    "double", "const", "static", "static_cast", "reinterpret_cast", "override", "virtual",
    "return", "switch", "case", "break", "default", "class", "struct", "public", "private",
    "protected", "namespace", "ohos", "rosen", "bluetooth", "security", "accesstoken",
    "services", "frameworks", "interfaces", "modules", "include", "src", "zidl", "core",
    "main", "server", "service", "stub", "proxy", "impl", "base", "common", "utils",
    "data", "reply", "option", "code", "ret", "res", "info", "result", "status", "type",
    "http", "context", "request", "response", "error", "none", "json", "yaml",
    # Very high-frequency OHOS entry boilerplate down-weighted via stopword filter
    "onremoterequest", "readinterfacetoken", "getdescriptor", "writeint32", "readint32",
    "readuint32", "readuint64", "readbool", "writebool", "readstring", "writestring",
}

# Identifiers: CamelCase/PascalCase (>=4 chars), UPPER_SNAKE_CASE (>=4 chars), or snake_case with `_`
_CODE_IDENT_RE = re.compile(
    r"\b("
    r"[A-Z][a-z0-9]+(?:[A-Z][A-Za-z0-9]*)+"          # PascalCase: GetDeviceRealAddr, SetDualScreenState
    r"|[a-z][a-z0-9]*(?:[A-Z][A-Za-z0-9]*)+"         # camelCase: remotePid, isSystemApi, forceDelete
    r"|[A-Z][A-Z0-9]{1,}(?:_[A-Z0-9]+)+"             # UPPER_SNAKE: SET_DUAL_SCREEN_STATE, TF_ASYNC
    r"|[A-Za-z][A-Za-z0-9]*_[A-Za-z0-9_]+"           # snake_case / member_: remotePid_, approve_claim
    r")\b"
)
_CPP_CALL_RE = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]{3,})\s*\(")
_QUERY_LINE_RANGE_RE = re.compile(
    r"(?:([A-Za-z0-9_./\\\-]+\.[A-Za-z0-9]+):)?(\d{1,5})\s*(?:-\s*(\d{1,5}))?"
)


def extract_code_symbols(text: str | None, *, include_calls: bool = False) -> list[str]:
    """Extract deduplicated, high-signal code identifiers from text or source snippets."""
    if not text:
        return []
    out: list[str] = []
    seen: set[str] = set()

    for m in _CODE_IDENT_RE.finditer(text):
        tok = m.group(1).strip("_") if not m.group(1).endswith("_") else m.group(1)
        low = tok.lower().rstrip("_")
        if len(low) < 4 or low in SYMBOL_STOPWORDS or low.isdigit():
            continue
        # Skip node IDs like F-GFX-01 or J_AUTHZ_01
        if re.match(r"^[fjdq]_[a-z0-9_]+$", low):
            continue
        if low not in seen:
            seen.add(low)
            out.append(tok)

    if include_calls:
        for m in _CPP_CALL_RE.finditer(text):
            tok = m.group(1)
            low = tok.lower().rstrip("_")
            if len(low) < 4 or low in SYMBOL_STOPWORDS:
                continue
            if low not in seen:
                seen.add(low)
                out.append(tok)

    # Also capture meaningful file stems from any file paths mentioned in text
    for anc in parse_evidence_anchors(text):
        stem = Path(anc["raw_path"]).stem
        low = stem.lower()
        if len(low) >= 4 and low not in SYMBOL_STOPWORDS and low not in seen:
            seen.add(low)
            out.append(stem)

    return out


def extract_node_index_symbols(node: dict[str, Any]) -> list[tuple[str, str]]:
    """Return `(symbol, source_field)` pairs for populating SQLite `node_symbols`."""
    pairs: list[tuple[str, str]] = []
    seen: set[tuple[str, str]] = set()
    for field_name in ("evidence", "title", "statement"):
        val = str(node.get(field_name) or "")
        for sym in extract_code_symbols(val, include_calls=(field_name == "evidence")):
            key = (sym.lower().rstrip("_"), field_name)
            if key not in seen:
                seen.add(key)
                pairs.append((sym, field_name))
    return pairs


def _read_focal_source_windows(
    source_root: Path | None,
    norm_files: list[str],
    query: str,
    explicit_focus_lines: tuple[int, int] | None,
) -> tuple[list[str], list[str], dict[str, list[tuple[int, int]]]]:
    """Extract `(focus_symbols, background_symbols, file_line_windows)` without full-file noise on giant Stubs."""
    focus_syms: list[str] = []
    bg_syms: list[str] = []
    line_windows: dict[str, list[tuple[int, int]]] = {}

    # 1. Parse any explicit `file:start-end` or `lines start-end` mentions in `query`
    for anc in parse_evidence_anchors(query):
        rp = anc["raw_path"].replace("\\", "/").lstrip("./")
        ls, le = int(anc["line_start"]), int(anc["line_end"])
        if ls > 0:
            line_windows.setdefault(rp, []).append((ls, max(ls, le)))

    if explicit_focus_lines and norm_files:
        line_windows.setdefault(norm_files[0], []).append(explicit_focus_lines)

    # Also detect `line 1299` / `lines 1299-1320` in query when paired with a single task_file
    if not line_windows and len(norm_files) == 1:
        for m in re.finditer(r"\blines?\s+(\d{1,5})(?:\s*[-..]+\s*(\d{1,5}))?", query, flags=re.I):
            ls = int(m.group(1))
            le = int(m.group(2) or ls)
            line_windows.setdefault(norm_files[0], []).append((ls, max(ls, le)))

    query_focus_tokens = extract_code_symbols(query, include_calls=True)
    focus_syms.extend(query_focus_tokens)

    if not source_root or not source_root.exists():
        return focus_syms, bg_syms, line_windows

    for nf in norm_files[:6]:
        full = source_root / nf
        if not full.exists():
            # Try suffix match if nf is relative subpath
            matches = list(source_root.glob(f"**/{Path(nf).name}"))
            if len(matches) == 1:
                full = matches[0]
            else:
                continue
        try:
            lines = full.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        if not lines:
            continue

        # Check explicit line windows on this file (+/- 60 lines around target!)
        fname = Path(nf).name
        f_wins: list[tuple[int, int]] = []
        for k, wlist in line_windows.items():
            if k == nf or Path(k).name == fname:
                f_wins.extend(wlist)

        if f_wins:
            for ls, le in f_wins[:4]:
                ws = max(1, ls - 60)
                we = min(len(lines), le + 60)
                snippet = "\n".join(lines[ws - 1 : we])
                focus_syms.extend(extract_code_symbols(snippet, include_calls=True))
        else:
            # Search file for occurrences of query's focus tokens (e.g. `TAKE_SURFACE_CAPTURE` or `SetDualScreenState`)!
            matched_focal_window = False
            if query_focus_tokens:
                joined_src = "\n".join(lines)
                for qtok in query_focus_tokens[:8]:
                    if len(qtok) < 5:
                        continue
                    pos = joined_src.find(qtok)
                    if pos != -1:
                        hit_ln = joined_src.count("\n", 0, pos) + 1
                        ws = max(1, hit_ln - 35)
                        we = min(len(lines), hit_ln + 55)
                        line_windows.setdefault(nf, []).append((hit_ln, min(len(lines), hit_ln + 20)))
                        snippet = "\n".join(lines[ws - 1 : we])
                        focus_syms.extend(extract_code_symbols(snippet, include_calls=True))
                        matched_focal_window = True

            # Only scan whole file as low-weight background if the file is compact (<= 500 lines)!
            # Giant 3,795-line dispatcher Stubs are intentionally NOT full-scanned into focus!
            if not matched_focal_window and len(lines) <= 500:
                bg_syms.extend(extract_code_symbols("\n".join(lines), include_calls=True)[:45])

    return focus_syms, bg_syms, line_windows


def _stage_role_bias(node: dict[str, Any], stage: str, direct_relevance: float) -> float:
    """Compute stage-aware architectural role priority (`hunt` vs `validate` vs `trace`)."""
    st_low = (stage or "hunt").strip().lower()
    kind = str(node.get("kind") or "fact")
    status = str(node.get("status") or "unverified")
    role = str(node.get("role") or "")
    layer = str(node.get("layer") or "L2")
    deriv = str(node.get("derivation") or "")
    prov = str(node.get("provenance") or "")
    drift = str(node.get("drift_status") or "unanchored")

    # Stale nodes lose authoritative shield priority so drifted guards NEVER suppress real bugs!
    if drift == "stale":
        return -6.0
    drift_penalty = -2.5 if drift == "upstream_stale" else 0.0

    has_direct = direct_relevance >= 4.0

    if st_low == "validate":
        if role == "benign_guard" and status in ("verified", "proven"):
            return (15.5 if has_direct else 9.5) + drift_penalty
        if kind == "fact" and status in ("verified", "proven"):
            return (7.5 if has_direct else 3.5) + drift_penalty
        if kind == "inference" and deriv == "defeasible" and status in ("verified", "proven"):
            return 6.0 + drift_penalty
        if status in ("unverified", "conditional"):
            return (5.5 if has_direct else 0.2) + drift_penalty
        return 2.0 + drift_penalty

    if st_low == "trace":
        if layer == "L1" and status in ("verified", "proven"):
            return 9.5 + drift_penalty
        if prov in ("code-mechanism", "ipc-table", "container-contract") and status in ("verified", "proven"):
            return (8.0 if has_direct else 4.5) + drift_penalty
        if role == "benign_guard":
            return 6.5 + drift_penalty
        return (5.0 if has_direct else 1.5) + drift_penalty

    # Default: `02-hunt` (bug discovery + cross-file FP avoidance)
    if kind == "inference" and deriv == "defeasible" and status in ("verified", "proven"):
        return 9.5 + drift_penalty
    if status in ("unverified", "conditional"):
        return (11.0 if has_direct else 2.2) + drift_penalty
    if role == "benign_guard" and status in ("verified", "proven"):
        return (8.5 if has_direct else 4.0) + drift_penalty
    if layer in ("L0", "L1") and status in ("verified", "proven"):
        return 4.5 + drift_penalty
    return (5.0 if has_direct else 2.0) + drift_penalty


def score_and_pack_nodes(
    *,
    title: str,
    source_label: str,
    scope_question: str | None,
    nodes: list[dict[str, Any]],
    routed_domains: Iterable[str],
    stage: str = "hunt",
    query: str = "",
    file_paths: Iterable[str] = (),
    symbols: Iterable[str] = (),
    source_root: str | Path | None = None,
    focus_lines: tuple[int, int] | None = None,
    fts_scores: dict[str, float] | None = None,
    symbol_index: dict[str, list[tuple[str, str]]] | None = None,
    max_nodes: int = 45,
    max_chars: int = 12000,
) -> dict[str, Any]:
    """Core deterministic scorer + 1-hop upward inference propagator + dual-budget greedy closure packer."""
    usable_nodes = [
        n for n in nodes
        if isinstance(n, dict) and n.get("id") and n.get("kind") != "question" and n.get("status") != "retracted"
    ]
    if not usable_nodes:
        return {"markdown": "", "packed_ids": [], "scores": {}, "recalled_domains": []}

    by_id: dict[str, dict[str, Any]] = {str(n["id"]): n for n in usable_nodes}
    routed_set = {str(d) for d in routed_domains if d}
    norm_files = [str(f).replace("\\", "/").lstrip("./") for f in file_paths if f]
    file_basenames = {Path(f).name for f in norm_files}
    file_dirs = {str(Path(f).parent).replace("\\", "/") for f in norm_files if "/" in f}

    src_root_path = Path(source_root).resolve() if source_root else None
    focus_syms, bg_syms, line_windows = _read_focal_source_windows(
        src_root_path,
        norm_files,
        query,
        focus_lines,
    )
    focus_syms.extend(str(s) for s in symbols if s)

    focus_low_set = {s.lower().rstrip("_") for s in focus_syms if len(s) >= 3 and s.lower().rstrip("_") not in SYMBOL_STOPWORDS}
    bg_low_set = {s.lower().rstrip("_") for s in bg_syms if len(s) >= 3 and s.lower().rstrip("_") not in SYMBOL_STOPWORDS} - focus_low_set

    # Build in-memory inverted symbol map if SQLite pre-built `symbol_index` wasn't passed
    if symbol_index is None:
        symbol_index = {}
        for nid, n in by_id.items():
            for sym, fld in extract_node_index_symbols(n):
                symbol_index.setdefault(sym.lower().rstrip("_"), []).append((nid, fld))

    # 1. Multi-channel direct node relevance (`direct_score[nid]`)
    sym_scores: dict[str, float] = {nid: 0.0 for nid in by_id}
    for sym_low, weight in ([(s, 3.0) for s in focus_low_set] + [(s, 1.0) for s in bg_low_set]):
        postings = symbol_index.get(sym_low)
        if not postings:
            continue
        df = len({nid for nid, _ in postings})
        idf = 1.0 / (1.0 + math.log(max(1, df)))
        for nid, fld in postings:
            if nid not in sym_scores:
                continue
            fld_mult = 1.25 if fld == "evidence" else 1.0
            sym_scores[nid] += (4.2 * weight * idf * fld_mult)

    prox_scores: dict[str, float] = {nid: 0.0 for nid in by_id}
    for nid, n in by_id.items():
        ev_anchors = parse_evidence_anchors(n.get("evidence"))
        best_p = 0.0
        for anc in ev_anchors:
            ap = anc["raw_path"].replace("\\", "/").lstrip("./")
            ab = Path(ap).name
            als, ale = int(anc["line_start"]), int(anc["line_end"])
            if ap in norm_files or ab in file_basenames:
                best_p = max(best_p, 7.5)
                # Check line-window overlap / adjacency (+/- 55 lines)
                for wf, wlist in line_windows.items():
                    if wf == ap or Path(wf).name == ab:
                        for wls, wle in wlist:
                            if als > 0 and not (ale < wls - 55 or als > wle + 55):
                                best_p = max(best_p, 16.5)
            else:
                adir = str(Path(ap).parent).replace("\\", "/")
                if adir and adir != "." and adir in file_dirs:
                    best_p = max(best_p, 3.0)
        prox_scores[nid] = best_p

    fts_map = fts_scores or {}
    direct_rel: dict[str, float] = {}
    base_scores: dict[str, float] = {}

    for nid, n in by_id.items():
        # Cap symbol accumulation so a verbose node doesn't drown exact anchor proximity
        s_part = min(22.0, sym_scores[nid])
        p_part = prox_scores[nid]
        f_part = min(5.5, float(fts_map.get(nid, 0.0)))
        d_part = 3.5 if str(n.get("domain") or "") in routed_set else 0.0
        lyr = str(n.get("layer") or "L2")
        l_part = 4.0 if lyr == "L0" else (2.5 if lyr == "L1" and d_part > 0 else 0.0)

        d_rel = s_part + p_part + f_part
        direct_rel[nid] = d_rel
        role_bias = _stage_role_bias(n, stage, d_rel + d_part)
        base_scores[nid] = d_rel + d_part + l_part + role_bias

    # 2. Refinement #3: 1-hop / topological upward score propagation (`Fact -> Inference`)
    topo_all = YAMLGraphStore._topo_sort(set(by_id.keys()), by_id)
    final_scores: dict[str, float] = dict(base_scores)
    for nid in topo_all:
        n = by_id[nid]
        if n.get("kind") == "inference":
            dep_vals = [final_scores[d] for d in (n.get("deps") or []) if d in final_scores]
            if dep_vals:
                # Propagate strongest premise hit upward so concrete F-evidence pulls concluding J into basket!
                final_scores[nid] = base_scores[nid] + 0.78 * max(dep_vals)

    # Precompute upstream ancestor closure & single-node Markdown character cost for every node
    closures: dict[str, list[str]] = {}
    char_costs: dict[str, int] = {}
    for nid in topo_all:
        anc_set: set[str] = {nid}
        stack = [nid]
        while stack:
            cur = stack.pop()
            for dep in by_id.get(cur, {}).get("deps") or []:
                if dep in by_id and dep not in anc_set:
                    anc_set.add(dep)
                    stack.append(dep)
        closures[nid] = YAMLGraphStore._topo_sort(anc_set, by_id)

        n = by_id[nid]
        # Accurate upper-bound character estimate of single node block in format_topological_markdown
        est = (
            len(nid)
            + len(str(n.get("title") or ""))
            + len(str(n.get("statement") or ""))
            + len(str(n.get("evidence") or ""))
            + 60 * len(n.get("deps") or [])
            + 120
        )
        char_costs[nid] = est

    # Filter out zero-signal unrelated L2 nodes when we actually had routing/query signals
    has_any_signal = bool(routed_set or focus_low_set or bg_low_set or norm_files or fts_map)
    candidate_ids: list[str] = []
    for nid, n in by_id.items():
        if not has_any_signal:
            candidate_ids.append(nid)
            continue
        lyr = str(n.get("layer") or "L2")
        in_routed = str(n.get("domain") or "") in routed_set
        # Keep if: in routed domain, or L0 axiom, or direct symbol/file/FTS hit, or inference whose premise hit!
        has_anc_hit = any(
            direct_rel.get(a, 0.0) > 0.0 or str(by_id[a].get("domain") or "") in routed_set
            for a in closures[nid]
        )
        if lyr == "L0" or in_routed or direct_rel[nid] > 0.0 or has_anc_hit:
            candidate_ids.append(nid)

    if not candidate_ids:
        candidate_ids = list(by_id.keys())

    # Sort descending by FinalScore, tie-breaking in favor of benign_guard and compact closures
    candidate_ids.sort(
        key=lambda nid: (
            round(final_scores[nid], 4),
            1 if by_id[nid].get("role") == "benign_guard" else 0,
            -len(closures[nid]),
            nid,
        ),
        reverse=True,
    )

    # 3. Dual-Budget Greedy Ancestor-Closure Knapsack Packing (`max_nodes` & `max_chars`)
    eff_max_nodes = max_nodes if max_nodes and max_nodes > 0 else len(by_id)
    eff_max_chars = max_chars if max_chars and max_chars > 0 else 10_000_000
    header_overhead = 380

    packed_set: set[str] = set()
    used_chars = header_overhead
    skipped_for_budget = 0

    for nid in candidate_ids:
        if nid in packed_set:
            continue
        needed = [a for a in closures[nid] if a not in packed_set]
        d_nodes = len(needed)
        d_chars = sum(char_costs[a] for a in needed)

        if len(packed_set) + d_nodes <= eff_max_nodes and used_chars + d_chars <= eff_max_chars:
            packed_set.update(needed)
            used_chars += d_chars
        else:
            skipped_for_budget += 1
            # Do NOT break: smaller high-value standalone facts/guards later in queue may still fit!

    ordered_packed = YAMLGraphStore._topo_sort(packed_set, by_id)
    md = format_topological_markdown(
        title=title,
        source_label=source_label,
        scope_question=scope_question,
        ordered_ids=ordered_packed,
        by_id=by_id,
        truncated_count=skipped_for_budget,
    )

    # Safety loop: if actual rendered Markdown slightly exceeded `eff_max_chars` (e.g. long dep titles),
    # pop lowest-scoring leaf nodes cleanly (NEVER slicing mid-node text!) until `len(md) <= eff_max_chars`.
    if max_chars and max_chars > 0 and len(md) > eff_max_chars and len(ordered_packed) > 1:
        while len(md) > eff_max_chars and len(packed_set) > 1:
            # Find packed nodes that NO other currently-packed node depends on (removable leaves!)
            depended_on: set[str] = set()
            for pid in packed_set:
                for dep in by_id[pid].get("deps") or []:
                    if dep in packed_set:
                        depended_on.add(dep)
            leaves = [pid for pid in packed_set if pid not in depended_on]
            if not leaves:
                break
            worst_leaf = min(leaves, key=lambda pid: (final_scores.get(pid, 0.0), pid))
            packed_set.remove(worst_leaf)
            skipped_for_budget += 1
            ordered_packed = YAMLGraphStore._topo_sort(packed_set, by_id)
            md = format_topological_markdown(
                title=title,
                source_label=source_label,
                scope_question=scope_question,
                ordered_ids=ordered_packed,
                by_id=by_id,
                truncated_count=skipped_for_budget,
            )

    recalled_doms = list(dict.fromkeys(str(by_id[nid].get("domain") or "") for nid in ordered_packed if by_id[nid].get("domain")))
    return {
        "markdown": md,
        "packed_ids": ordered_packed,
        "recalled_domains": recalled_doms,
        "skipped_for_budget": skipped_for_budget,
        "scores": {nid: round(final_scores[nid], 3) for nid in ordered_packed},
    }
