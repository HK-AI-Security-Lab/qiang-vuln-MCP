"""Stage-2 zero-dependency SQLiteGraphStore with recursive CTE DAG queries, anchor locks & staging state machine.

Architecture principles:
  - Layered Git YAML files (L0 -> L1 -> L2) serve as the human-reviewed Source of Truth.
  - ``SQLiteGraphStore.compile_from_yaml`` compiles multi-layer YAML + domain_routes.json into
    a single portable ``rgraph.sqlite3`` file (stdlib ``sqlite3``, zero Docker/server overhead).
  - ``node_anchors`` stores cryptographic code snippet locks and tracks drift (`ok` / `shifted` / `stale`).
  - ``staging_candidates`` implements a deduplicated 4-state review queue (`pending` / `applied` /
    `discarded` / `expired`) with automatic sign-off archival and TTL garbage collection (`gc_staging`).
"""

from __future__ import annotations

import json
import re
import shutil
import sqlite3
import time
from pathlib import Path
from typing import Any, Iterable

import yaml

from .store import DomainRouter, YAMLGraphStore, format_topological_markdown, load_layered_graph

DDL = """
PRAGMA foreign_keys = ON;

CREATE TABLE IF NOT EXISTS graphs (
    repo_id TEXT PRIMARY KEY,
    title TEXT NOT NULL,
    version INTEGER NOT NULL DEFAULT 1,
    scope_question TEXT,
    source_yaml TEXT NOT NULL,
    layer_chain_json TEXT NOT NULL,
    compiled_at TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS nodes (
    repo_id TEXT NOT NULL,
    id TEXT NOT NULL,
    ord INTEGER NOT NULL,
    layer TEXT NOT NULL DEFAULT 'L2',
    source_graph TEXT,
    domain TEXT NOT NULL,
    kind TEXT NOT NULL,
    status TEXT NOT NULL,
    subkind TEXT,
    role TEXT,
    title TEXT,
    statement TEXT NOT NULL,
    basis TEXT,
    evidence TEXT,
    drift_status TEXT NOT NULL DEFAULT 'unanchored',
    drift_note TEXT,
    raw_json TEXT NOT NULL,
    PRIMARY KEY (repo_id, id)
);

CREATE INDEX IF NOT EXISTS idx_nodes_domain ON nodes(repo_id, domain);
CREATE INDEX IF NOT EXISTS idx_nodes_layer ON nodes(repo_id, layer);
CREATE INDEX IF NOT EXISTS idx_nodes_kind_status ON nodes(repo_id, kind, status);

CREATE TABLE IF NOT EXISTS edges (
    repo_id TEXT NOT NULL,
    src_id TEXT NOT NULL,
    dep_id TEXT NOT NULL,
    ord INTEGER NOT NULL DEFAULT 0,
    PRIMARY KEY (repo_id, src_id, dep_id)
);

CREATE INDEX IF NOT EXISTS idx_edges_src ON edges(repo_id, src_id);
CREATE INDEX IF NOT EXISTS idx_edges_dep ON edges(repo_id, dep_id);

CREATE TABLE IF NOT EXISTS routes (
    repo_id TEXT PRIMARY KEY,
    router_json TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS node_anchors (
    repo_id TEXT NOT NULL,
    node_id TEXT NOT NULL,
    anchor_idx INTEGER NOT NULL,
    raw_path TEXT,
    rel_path TEXT NOT NULL,
    line_start INTEGER NOT NULL DEFAULT 0,
    line_end INTEGER NOT NULL DEFAULT 0,
    snippet_sha256 TEXT NOT NULL,
    line_count INTEGER NOT NULL DEFAULT 0,
    head_line TEXT,
    anchor_state TEXT NOT NULL DEFAULT 'ok',
    relocated_start INTEGER,
    relocated_end INTEGER,
    locked_at TEXT,
    checked_at TEXT,
    PRIMARY KEY (repo_id, node_id, anchor_idx)
);

CREATE INDEX IF NOT EXISTS idx_anchors_state ON node_anchors(repo_id, anchor_state);

CREATE TABLE IF NOT EXISTS staging_candidates (
    repo_id TEXT NOT NULL,
    fingerprint TEXT NOT NULL,
    candidate_id TEXT NOT NULL,
    bucket TEXT NOT NULL,
    candidate_type TEXT NOT NULL,
    state TEXT NOT NULL DEFAULT 'pending',
    target_layer TEXT NOT NULL DEFAULT 'L2',
    domain TEXT NOT NULL DEFAULT 'general',
    file TEXT,
    lines TEXT,
    title TEXT,
    statement TEXT,
    evidence TEXT,
    confidence REAL NOT NULL DEFAULT 0.0,
    hit_count INTEGER NOT NULL DEFAULT 1,
    source_run TEXT,
    payload_json TEXT NOT NULL,
    created_at REAL NOT NULL,
    updated_at REAL NOT NULL,
    expires_at REAL,
    resolved_at REAL,
    resolved_by TEXT,
    resolved_node_id TEXT,
    resolution_action TEXT,
    resolution_note TEXT,
    PRIMARY KEY (repo_id, fingerprint)
);

CREATE INDEX IF NOT EXISTS idx_staging_state ON staging_candidates(repo_id, state, bucket);
CREATE INDEX IF NOT EXISTS idx_staging_cid ON staging_candidates(repo_id, candidate_id);

CREATE TABLE IF NOT EXISTS node_symbols (
    repo_id TEXT NOT NULL,
    symbol TEXT NOT NULL,
    symbol_low TEXT NOT NULL,
    node_id TEXT NOT NULL,
    source_field TEXT NOT NULL,
    PRIMARY KEY (repo_id, symbol_low, node_id, source_field)
);

CREATE INDEX IF NOT EXISTS idx_node_symbols_low ON node_symbols(repo_id, symbol_low);

CREATE TABLE IF NOT EXISTS review_audit_log (
    log_id INTEGER PRIMARY KEY AUTOINCREMENT,
    repo_id TEXT NOT NULL,
    patch_source TEXT NOT NULL,
    candidate_id TEXT NOT NULL,
    action TEXT NOT NULL,
    resulting_node_id TEXT,
    target_layer TEXT NOT NULL,
    reviewer TEXT NOT NULL DEFAULT 'human',
    note TEXT,
    created_at TEXT NOT NULL
);
"""

_BUCKET_UI_CODE = {
    "invariant": "inv",
    "inv": "inv",
    "question": "q",
    "q": "q",
    "defect": "def",
    "def": "def",
    "guard": "grd",
    "grd": "grd",
}
_BUCKET_CANON = {
    "invariant": "invariant",
    "inv": "invariant",
    "question": "question",
    "q": "question",
    "defect": "defect",
    "def": "defect",
    "guard": "guard",
    "grd": "guard",
}
_BUCKET_PREFIX = {
    "invariant": "CAND-INV-",
    "question": "CAND-Q-",
    "defect": "CAND-DEF-",
    "guard": "CAND-GRD-",
}


def compute_candidate_fingerprint(cand: dict[str, Any]) -> str:
    """Compute a deterministic, run-independent semantic fingerprint for candidate deduplication."""
    ctype = str(cand.get("candidate_type") or "").strip()
    if ctype == "mined_l2_invariant" or cand.get("suggested_invariant_id"):
        dom = str(cand.get("domain") or "").strip()
        t_norm = re.sub(r"\s+", " ", str(cand.get("title") or cand.get("suggested_invariant_id") or "")).strip()[:80]
        return f"invariant:{dom}:{t_norm}"
    if ctype == "unresolved_question" or cand.get("suggested_node_id"):
        qid = str(cand.get("suggested_node_id") or cand.get("title") or "").strip()
        return f"question:{qid}"

    gid = cand.get("gap_node_id") or cand.get("refuted_gap_id")
    if gid:
        return f"gap:{ctype}:{str(gid).strip()}"

    norm_file = str(cand.get("file") or "").replace("\\", "/").lstrip("./")
    lines_str = str(cand.get("lines") or "")
    m = re.match(r"(\d+)", lines_str)
    line_bucket = (int(m.group(1)) // 25) * 25 if m else 0
    if norm_file:
        return f"{ctype}:{norm_file}:{line_bucket}"
    title_norm = re.sub(r"\s+", " ", str(cand.get("title") or "")).strip()[:80]
    return f"{ctype}:title:{title_norm}"


class SQLiteGraphStore:
    """Single-file compiled SQLite reasoning graph store implementing GraphStore."""

    def __init__(self, db_path: str | Path) -> None:
        self.db_path = Path(db_path)
        self.db_path.parent.mkdir(parents=True, exist_ok=True)
        self._fallback_routers: dict[str, DomainRouter] = {}
        self._init_schema()

    def _connect(self) -> sqlite3.Connection:
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        return conn

    def _init_schema(self) -> None:
        self._fts5_enabled = False
        with self._connect() as conn:
            conn.executescript(DDL)
            cols = {str(r["name"]) for r in conn.execute("PRAGMA table_info(nodes)").fetchall()}
            if "drift_status" not in cols:
                conn.execute("ALTER TABLE nodes ADD COLUMN drift_status TEXT NOT NULL DEFAULT 'unanchored'")
            if "drift_note" not in cols:
                conn.execute("ALTER TABLE nodes ADD COLUMN drift_note TEXT")
            try:
                conn.execute(
                    """
                    CREATE VIRTUAL TABLE IF NOT EXISTS nodes_fts USING fts5(
                        repo_id UNINDEXED,
                        node_id UNINDEXED,
                        domain,
                        title,
                        statement,
                        evidence,
                        tokenize='unicode61 tokenchars "_"'
                    )
                    """
                )
                self._fts5_enabled = True
            except sqlite3.OperationalError:
                self._fts5_enabled = False

    def set_fallback_router(self, repo_id: str, router: DomainRouter) -> None:
        self._fallback_routers[repo_id] = router

    def list_repo_ids(self) -> list[str]:
        with self._connect() as conn:
            rows = conn.execute("SELECT repo_id FROM graphs ORDER BY repo_id").fetchall()
            return [str(r["repo_id"]) for r in rows]

    def _resolve_repo_id(self, conn: sqlite3.Connection, repo_id: str | None) -> str:
        if repo_id:
            row = conn.execute("SELECT repo_id FROM graphs WHERE repo_id = ?", (repo_id,)).fetchone()
            if row:
                return str(row["repo_id"])
        all_rows = conn.execute("SELECT repo_id FROM graphs ORDER BY compiled_at DESC").fetchall()
        if len(all_rows) == 1:
            return str(all_rows[0]["repo_id"])
        if repo_id and not all_rows:
            return repo_id
        raise KeyError(f"Unknown repo_id {repo_id!r} in {self.db_path}")

    def compile_from_yaml(
        self,
        repo_id: str,
        yaml_path: str | Path,
        routes_path: str | Path | None = None,
        *,
        repo_root: str | Path | None = None,
    ) -> dict[str, Any]:
        """Compile a single or multi-layer (L0->L1->L2) YAML graph + router into SQLite."""
        yp = Path(yaml_path).resolve()
        merged, layer_chain = load_layered_graph(yp)
        router = DomainRouter.from_file(routes_path)
        scope = merged.get("scope")
        scope_q = scope.get("question") if isinstance(scope, dict) else None
        now = time.strftime("%Y-%m-%dT%H:%M:%S%z")

        with self._connect() as conn:
            # Preserve prior drift statuses & existing router if routes_path is omitted during recompile
            prev_drift: dict[str, tuple[str, str | None]] = {}
            for r in conn.execute(
                "SELECT id, drift_status, drift_note FROM nodes WHERE repo_id = ?", (repo_id,)
            ).fetchall():
                prev_drift[str(r["id"])] = (str(r["drift_status"] or "unanchored"), r["drift_note"])

            prev_router_json: str | None = None
            if not router.raw_config:
                rrow = conn.execute("SELECT router_json FROM routes WHERE repo_id = ?", (repo_id,)).fetchone()
                if rrow:
                    prev_router_json = str(rrow["router_json"])

            conn.execute("DELETE FROM edges WHERE repo_id = ?", (repo_id,))
            conn.execute("DELETE FROM nodes WHERE repo_id = ?", (repo_id,))
            conn.execute("DELETE FROM routes WHERE repo_id = ?", (repo_id,))
            conn.execute("DELETE FROM node_symbols WHERE repo_id = ?", (repo_id,))
            if self._fts5_enabled:
                conn.execute("DELETE FROM nodes_fts WHERE repo_id = ?", (repo_id,))
            conn.execute(
                """
                INSERT OR REPLACE INTO graphs
                (repo_id, title, version, scope_question, source_yaml, layer_chain_json, compiled_at)
                VALUES (?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    repo_id,
                    str(merged.get("title") or repo_id),
                    int(merged.get("version") or 1),
                    scope_q,
                    str(yp),
                    json.dumps(layer_chain, ensure_ascii=False),
                    now,
                ),
            )
            if router.raw_config:
                conn.execute(
                    "INSERT OR REPLACE INTO routes (repo_id, router_json) VALUES (?, ?)",
                    (repo_id, json.dumps(router.raw_config, ensure_ascii=False)),
                )
            elif prev_router_json:
                conn.execute(
                    "INSERT OR REPLACE INTO routes (repo_id, router_json) VALUES (?, ?)",
                    (repo_id, prev_router_json),
                )

            edge_count = 0
            for idx, n in enumerate(merged.get("nodes") or []):
                nid = str(n["id"])
                kind = str(n.get("kind") or "fact")
                subkind = n.get("provenance") if kind == "fact" else n.get("derivation")
                d_st = str(n.get("drift_status") or prev_drift.get(nid, ("unanchored", None))[0])
                d_nt = n.get("drift_note") if n.get("drift_note") is not None else prev_drift.get(nid, ("unanchored", None))[1]
                enriched = dict(n)
                if d_st != "unanchored":
                    enriched["drift_status"] = d_st
                if d_nt:
                    enriched["drift_note"] = d_nt

                conn.execute(
                    """
                    INSERT INTO nodes
                    (repo_id, id, ord, layer, source_graph, domain, kind, status, subkind, role,
                     title, statement, basis, evidence, drift_status, drift_note, raw_json)
                    VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
                    """,
                    (
                        repo_id,
                        nid,
                        idx,
                        str(n.get("layer") or "L2"),
                        n.get("source_graph"),
                        str(n.get("domain") or "general"),
                        kind,
                        str(n.get("status") or "unverified"),
                        subkind,
                        n.get("role"),
                        n.get("title"),
                        str(n.get("statement") or ""),
                        n.get("basis"),
                        n.get("evidence"),
                        d_st,
                        d_nt,
                        json.dumps(enriched, ensure_ascii=False),
                    ),
                )
                for e_ord, dep in enumerate(n.get("deps") or []):
                    conn.execute(
                        "INSERT OR IGNORE INTO edges (repo_id, src_id, dep_id, ord) VALUES (?, ?, ?, ?)",
                        (repo_id, nid, str(dep), e_ord),
                    )
                    edge_count += 1

            self._index_nodes_symbols_and_fts(conn, repo_id, merged.get("nodes") or [])

        out_info: dict[str, Any] = {
            "db_path": str(self.db_path),
            "repo_id": repo_id,
            "compiled_nodes": len(merged.get("nodes") or []),
            "compiled_edges": edge_count,
            "layers": layer_chain,
        }
        if repo_root and Path(repo_root).exists():
            from .drift import build_anchor_locks

            locks = build_anchor_locks(yp, repo_root)
            self.save_anchor_locks(repo_id, locks)
            out_info["locked_anchors"] = locks["locked_anchor_count"]
        return out_info

    # ── Code Anchor Lock & Drift Persistence ─────────────────────────────────

    def save_anchor_locks(self, repo_id: str | None, lock_payload: dict[str, Any]) -> int:
        """Persist freshly locked snippet SHA-256 hashes into `node_anchors` and set locked nodes `ok`."""
        nodes_map: dict[str, list[dict[str, Any]]] = lock_payload.get("nodes") or {}
        count = 0
        with self._connect() as conn:
            actual = self._resolve_repo_id(conn, repo_id)
            conn.execute("DELETE FROM node_anchors WHERE repo_id = ?", (actual,))
            for nid, anchors in nodes_map.items():
                for anc in anchors:
                    conn.execute(
                        """
                        INSERT OR REPLACE INTO node_anchors
                        (repo_id, node_id, anchor_idx, raw_path, rel_path, line_start, line_end,
                         snippet_sha256, line_count, head_line, anchor_state, relocated_start,
                         relocated_end, locked_at, checked_at)
                        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 'ok', ?, ?, ?, ?)
                        """,
                        (
                            actual,
                            nid,
                            int(anc.get("anchor_idx") or 0),
                            anc.get("raw_path"),
                            str(anc["rel_path"]),
                            int(anc.get("line_start") or 0),
                            int(anc.get("line_end") or 0),
                            str(anc["snippet_sha256"]),
                            int(anc.get("line_count") or 0),
                            anc.get("head_line"),
                            int(anc.get("line_start") or 0),
                            int(anc.get("line_end") or 0),
                            anc.get("locked_at"),
                            anc.get("locked_at"),
                        ),
                    )
                    count += 1

            # Update nodes.drift_status = 'ok' for locked nodes, 'unanchored' for others
            rows = conn.execute("SELECT id, raw_json FROM nodes WHERE repo_id = ?", (actual,)).fetchall()
            for r in rows:
                nid = str(r["id"])
                st = "ok" if nid in nodes_map else "unanchored"
                raw = json.loads(r["raw_json"])
                raw["drift_status"] = st
                raw.pop("drift_note", None)
                conn.execute(
                    "UPDATE nodes SET drift_status = ?, drift_note = NULL, raw_json = ? WHERE repo_id = ? AND id = ?",
                    (st, json.dumps(raw, ensure_ascii=False), actual, nid),
                )
        return count

    def load_anchor_locks(self, repo_id: str | None = None) -> dict[str, list[dict[str, Any]]]:
        with self._connect() as conn:
            actual = self._resolve_repo_id(conn, repo_id)
            rows = conn.execute(
                "SELECT * FROM node_anchors WHERE repo_id = ? ORDER BY node_id, anchor_idx",
                (actual,),
            ).fetchall()
            out: dict[str, list[dict[str, Any]]] = {}
            for r in rows:
                out.setdefault(str(r["node_id"]), []).append(dict(r))
            return out

    def save_drift_results(
        self,
        *,
        repo_id: str | None,
        anchor_rows: list[dict[str, Any]],
        node_drift_status: dict[str, str],
        node_drift_notes: dict[str, str],
    ) -> None:
        with self._connect() as conn:
            actual = self._resolve_repo_id(conn, repo_id)
            for ar in anchor_rows:
                conn.execute(
                    """
                    UPDATE node_anchors
                    SET anchor_state = ?, relocated_start = ?, relocated_end = ?, checked_at = ?
                    WHERE repo_id = ? AND node_id = ? AND anchor_idx = ?
                    """,
                    (
                        str(ar.get("anchor_state") or "ok"),
                        ar.get("relocated_start"),
                        ar.get("relocated_end"),
                        ar.get("checked_at"),
                        actual,
                        str(ar["node_id"]),
                        int(ar.get("anchor_idx") or 0),
                    ),
                )

            rows = conn.execute("SELECT id, raw_json FROM nodes WHERE repo_id = ?", (actual,)).fetchall()
            for r in rows:
                nid = str(r["id"])
                st = node_drift_status.get(nid, "unanchored")
                nt = node_drift_notes.get(nid) or None
                raw = json.loads(r["raw_json"])
                raw["drift_status"] = st
                if nt:
                    raw["drift_note"] = nt
                else:
                    raw.pop("drift_note", None)
                conn.execute(
                    "UPDATE nodes SET drift_status = ?, drift_note = ?, raw_json = ? WHERE repo_id = ? AND id = ?",
                    (st, nt, json.dumps(raw, ensure_ascii=False), actual, nid),
                )

    def drift_summary(self, repo_id: str | None = None) -> dict[str, int]:
        with self._connect() as conn:
            actual = self._resolve_repo_id(conn, repo_id)
            rows = conn.execute(
                "SELECT drift_status, COUNT(*) AS c FROM nodes WHERE repo_id = ? GROUP BY drift_status",
                (actual,),
            ).fetchall()
            base = {"ok": 0, "shifted": 0, "stale": 0, "upstream_stale": 0, "unanchored": 0}
            for r in rows:
                k = str(r["drift_status"] or "unanchored")
                base[k] = int(r["c"])
            return base

    # ── Staging Candidate Deduplication State Machine & GC ───────────────────

    def _is_candidate_already_satisfied_in_graph(
        self,
        cand: dict[str, Any],
        nodes_by_id: dict[str, dict[str, Any]],
    ) -> str | None:
        """Return existing verified/retracted node_id if candidate was already resolved in YAML."""
        ctype = str(cand.get("candidate_type") or "")
        if ctype == "promote_existing_gap":
            gid = str(cand.get("gap_node_id") or "")
            gn = nodes_by_id.get(gid)
            if gn and gn.get("status") in ("verified", "proven", "retracted") and gn.get("drift_status") != "stale":
                return gid
        elif ctype == "refuted_gap_to_benign_guard":
            gid = str(cand.get("refuted_gap_id") or "")
            gn = nodes_by_id.get(gid)
            if gn and gn.get("status") == "retracted":
                return str(gn.get("retracted_by") or gid)
        elif ctype == "unresolved_question":
            fid = str(cand.get("suggested_answer_fact_id") or "")
            fn = nodes_by_id.get(fid)
            if fn and fn.get("status") in ("verified", "proven") and fn.get("drift_status") != "stale":
                return fid
            qid = str(cand.get("suggested_node_id") or "")
            qn = nodes_by_id.get(qid)
            if qn and qn.get("status") == "answered":
                return str(qn.get("answered_by") or qid)
        return None

    def _allocate_candidate_id(
        self,
        conn: sqlite3.Connection,
        actual_repo: str,
        bucket: str,
        preferred_id: str | None,
        fingerprint: str,
    ) -> str:
        prefix = _BUCKET_PREFIX[bucket]
        if preferred_id:
            clash = conn.execute(
                "SELECT fingerprint FROM staging_candidates WHERE repo_id = ? AND candidate_id = ?",
                (actual_repo, preferred_id),
            ).fetchone()
            if not clash or str(clash["fingerprint"]) == fingerprint:
                return preferred_id

        rows = conn.execute(
            "SELECT candidate_id FROM staging_candidates WHERE repo_id = ? AND bucket = ?",
            (actual_repo, bucket),
        ).fetchall()
        max_num = 0
        for r in rows:
            m = re.search(r"(\d+)$", str(r["candidate_id"]))
            if m:
                max_num = max(max_num, int(m.group(1)))
        return f"{prefix}{max_num + 1:02d}"

    def upsert_staging_patch(
        self,
        repo_id: str | None,
        patch_data: dict[str, Any],
        *,
        ttl_days: float = 30.0,
        reopen_stale: bool = True,
    ) -> dict[str, Any]:
        """Ingest & deduplicate distilled candidates into `staging_candidates` state machine."""
        now = time.time()
        expires = now + float(ttl_days) * 86400.0
        source_run = str(patch_data.get("source_run") or "")

        incoming: list[tuple[str, dict[str, Any]]] = []
        for inv in patch_data.get("invariant_candidates") or []:
            incoming.append(("invariant", dict(inv)))
        for q in patch_data.get("question_candidates") or []:
            incoming.append(("question", dict(q)))
        for d in patch_data.get("defect_candidates") or []:
            incoming.append(("defect", dict(d)))
        for g in patch_data.get("guard_candidates") or []:
            incoming.append(("guard", dict(g)))

        inserted = updated = skipped_resolved = reopened = auto_reconciled = 0

        with self._connect() as conn:
            actual = self._resolve_repo_id(conn, repo_id)
            nodes_by_id = {
                str(r["id"]): json.loads(r["raw_json"])
                for r in conn.execute("SELECT id, raw_json FROM nodes WHERE repo_id = ?", (actual,)).fetchall()
            }

            for bucket, cand in incoming:
                fp = compute_candidate_fingerprint(cand)
                already_nid = self._is_candidate_already_satisfied_in_graph(cand, nodes_by_id)
                existing = conn.execute(
                    "SELECT * FROM staging_candidates WHERE repo_id = ? AND fingerprint = ?",
                    (actual, fp),
                ).fetchone()

                if already_nid:
                    if existing and str(existing["state"]) == "pending":
                        conn.execute(
                            """
                            UPDATE staging_candidates
                            SET state = 'applied', resolved_at = ?, resolved_by = 'graph-reconcile',
                                resolved_node_id = ?, resolution_action = 'auto_reconcile',
                                resolution_note = '主图谱中目标节点已处于 verified/retracted 状态，自动核销归档'
                            WHERE repo_id = ? AND fingerprint = ?
                            """,
                            (now, already_nid, actual, fp),
                        )
                        auto_reconciled += 1
                    else:
                        skipped_resolved += 1
                    continue

                if existing:
                    ex_state = str(existing["state"])
                    ex_cid = str(existing["candidate_id"])
                    cand["candidate_id"] = ex_cid

                    if ex_state in ("applied", "discarded"):
                        res_nid = str(existing["resolved_node_id"] or "")
                        is_stale_in_graph = (
                            reopen_stale
                            and res_nid
                            and nodes_by_id.get(res_nid, {}).get("drift_status") == "stale"
                        )
                        if not is_stale_in_graph:
                            skipped_resolved += 1
                            continue
                        # Target node drifted -> reopen candidate for re-verification!
                        new_hits = int(existing["hit_count"] or 1) + 1
                        conn.execute(
                            """
                            UPDATE staging_candidates
                            SET state = 'pending', hit_count = ?, confidence = ?, source_run = ?,
                                payload_json = ?, updated_at = ?, expires_at = ?,
                                resolution_note = '关联主图谱节点发生代码锚点漂移 (stale)，自动重新激活待审'
                            WHERE repo_id = ? AND fingerprint = ?
                            """,
                            (
                                new_hits,
                                max(float(existing["confidence"] or 0.0), float(cand.get("confidence") or 0.0)),
                                source_run,
                                json.dumps(cand, ensure_ascii=False),
                                now,
                                expires,
                                actual,
                                fp,
                            ),
                        )
                        reopened += 1
                        continue

                    # Existing is pending or expired -> refresh & merge without duplicating!
                    same_run = bool(source_run and source_run == str(existing["source_run"] or ""))
                    new_hits = int(existing["hit_count"] or 1) + (0 if same_run else 1)
                    new_conf = max(float(existing["confidence"] or 0.0), float(cand.get("confidence") or 0.0))
                    cand["hit_count"] = new_hits
                    conn.execute(
                        """
                        UPDATE staging_candidates
                        SET state = 'pending', target_layer = ?, domain = ?, file = ?, lines = ?,
                            title = ?, statement = ?, evidence = ?, confidence = ?, hit_count = ?,
                            source_run = ?, payload_json = ?, updated_at = ?, expires_at = ?
                        WHERE repo_id = ? AND fingerprint = ?
                        """,
                        (
                            str(cand.get("target_layer") or existing["target_layer"] or "L2"),
                            str(cand.get("domain") or existing["domain"] or "general"),
                            cand.get("file"),
                            cand.get("lines"),
                            str(cand.get("title") or ""),
                            str(cand.get("statement") or ""),
                            str(cand.get("evidence") or ""),
                            new_conf,
                            new_hits,
                            source_run or existing["source_run"],
                            json.dumps(cand, ensure_ascii=False),
                            now,
                            expires,
                            actual,
                            fp,
                        ),
                    )
                    updated += 1
                else:
                    cid = self._allocate_candidate_id(conn, actual, bucket, cand.get("candidate_id"), fp)
                    cand["candidate_id"] = cid
                    cand["hit_count"] = 1
                    conn.execute(
                        """
                        INSERT INTO staging_candidates
                        (repo_id, fingerprint, candidate_id, bucket, candidate_type, state,
                         target_layer, domain, file, lines, title, statement, evidence,
                         confidence, hit_count, source_run, payload_json, created_at, updated_at, expires_at)
                        VALUES (?, ?, ?, ?, ?, 'pending', ?, ?, ?, ?, ?, ?, ?, ?, 1, ?, ?, ?, ?, ?)
                        """,
                        (
                            actual,
                            fp,
                            cid,
                            bucket,
                            str(cand.get("candidate_type") or ""),
                            str(cand.get("target_layer") or "L2"),
                            str(cand.get("domain") or "general"),
                            cand.get("file"),
                            cand.get("lines"),
                            str(cand.get("title") or ""),
                            str(cand.get("statement") or ""),
                            str(cand.get("evidence") or ""),
                            float(cand.get("confidence") or 0.0),
                            source_run,
                            json.dumps(cand, ensure_ascii=False),
                            now,
                            now,
                            expires,
                        ),
                    )
                    inserted += 1

            active_pending = conn.execute(
                "SELECT COUNT(*) AS c FROM staging_candidates WHERE repo_id = ? AND state = 'pending'",
                (actual,),
            ).fetchone()["c"]

        return {
            "repo_id": actual,
            "inserted_pending": inserted,
            "updated_pending": updated,
            "skipped_already_resolved": skipped_resolved,
            "auto_reconciled_applied": auto_reconciled,
            "reopened_from_stale": reopened,
            "active_pending_total": int(active_pending),
        }

    def list_staging_candidates(
        self,
        repo_id: str | None = None,
        *,
        states: Iterable[str] | None = ("pending",),
        bucket: str | None = None,
    ) -> list[dict[str, Any]]:
        with self._connect() as conn:
            actual = self._resolve_repo_id(conn, repo_id)
            clauses = ["repo_id = ?"]
            params: list[Any] = [actual]
            if states is not None:
                st_list = [str(s) for s in states]
                if not st_list:
                    return []
                clauses.append(f"state IN ({','.join('?' for _ in st_list)})")
                params.extend(st_list)
            if bucket:
                b_canon = _BUCKET_CANON.get(bucket, bucket)
                clauses.append("bucket = ?")
                params.append(b_canon)

            q = (
                f"SELECT * FROM staging_candidates WHERE {' AND '.join(clauses)} "
                "ORDER BY CASE bucket WHEN 'question' THEN 0 WHEN 'defect' THEN 1 ELSE 2 END, candidate_id ASC"
            )
            rows = conn.execute(q, params).fetchall()
            out: list[dict[str, Any]] = []
            for r in rows:
                payload = json.loads(r["payload_json"])
                b_str = str(r["bucket"])
                out.append({
                    **payload,
                    "candidate_id": str(r["candidate_id"]),
                    "fingerprint": str(r["fingerprint"]),
                    "bucket": b_str,
                    "_bucket": _BUCKET_UI_CODE.get(b_str, "def"),
                    "state": str(r["state"]),
                    "hit_count": int(r["hit_count"] or 1),
                    "created_at": r["created_at"],
                    "updated_at": r["updated_at"],
                    "expires_at": r["expires_at"],
                    "resolved_at": r["resolved_at"],
                    "resolved_by": r["resolved_by"],
                    "resolved_node_id": r["resolved_node_id"],
                    "resolution_action": r["resolution_action"],
                    "resolution_note": r["resolution_note"],
                })
            return out

    def staging_counts(self, repo_id: str | None = None) -> dict[str, Any]:
        with self._connect() as conn:
            actual = self._resolve_repo_id(conn, repo_id)
            by_state = {"pending": 0, "applied": 0, "discarded": 0, "expired": 0}
            for r in conn.execute(
                "SELECT state, COUNT(*) AS c FROM staging_candidates WHERE repo_id = ? GROUP BY state",
                (actual,),
            ).fetchall():
                by_state[str(r["state"])] = int(r["c"])

            pending_by_bucket = {"invariants": 0, "questions": 0, "defects": 0, "guards": 0}
            map_key = {"invariant": "invariants", "question": "questions", "defect": "defects", "guard": "guards"}
            for r in conn.execute(
                "SELECT bucket, COUNT(*) AS c FROM staging_candidates WHERE repo_id = ? AND state = 'pending' GROUP BY bucket",
                (actual,),
            ).fetchall():
                mk = map_key.get(str(r["bucket"]))
                if mk:
                    pending_by_bucket[mk] = int(r["c"])
            return {"by_state": by_state, "pending_by_bucket": pending_by_bucket}

    def resolve_staging_candidates(
        self,
        repo_id: str | None,
        resolutions: list[dict[str, Any]],
        *,
        reviewer: str = "human",
    ) -> int:
        """Transition signed-off candidates in `staging_candidates` to `applied` or `discarded`."""
        now = time.time()
        changed = 0
        with self._connect() as conn:
            actual = self._resolve_repo_id(conn, repo_id)
            for rec in resolutions:
                cid = str(rec.get("candidate_id") or "")
                fp = str(rec.get("fingerprint") or "")
                action = str(rec.get("action") or "").lower()
                if (not cid and not fp) or not action:
                    continue
                new_state = "discarded" if action == "discard" else "applied"
                cur = conn.execute(
                    """
                    UPDATE staging_candidates
                    SET state = ?, updated_at = ?, resolved_at = ?, resolved_by = ?,
                        resolved_node_id = ?, resolution_action = ?, resolution_note = ?
                    WHERE repo_id = ? AND (candidate_id = ? OR (? != '' AND fingerprint = ?))
                    """,
                    (
                        new_state,
                        now,
                        now,
                        reviewer,
                        rec.get("resulting_node_id"),
                        action,
                        rec.get("note") or "",
                        actual,
                        cid,
                        fp,
                        fp,
                    ),
                )
                changed += cur.rowcount
        return changed

    def gc_staging(
        self,
        repo_id: str | None = None,
        *,
        ttl_days: float | None = 30.0,
        max_age_seconds: float | None = None,
        repo_root: str | Path | None = None,
        purge_terminal_days: float | None = None,
        purge_all_terminal: bool = False,
        patches_dir: str | Path | None = None,
        delete_archived_patches: bool = False,
    ) -> dict[str, Any]:
        """Garbage-collect staging candidates: reconcile graph, expire by TTL/dead-file, purge terminal, archive patches."""
        now = time.time()
        reconciled = expired_ttl = expired_missing = purged = 0
        archived_patches: list[str] = []

        file_idx = None
        if repo_root and Path(repo_root).exists():
            from .drift import RepoFileIndex

            file_idx = RepoFileIndex(repo_root)

        with self._connect() as conn:
            actual = self._resolve_repo_id(conn, repo_id)
            nodes_by_id = {
                str(r["id"]): json.loads(r["raw_json"])
                for r in conn.execute("SELECT id, raw_json FROM nodes WHERE repo_id = ?", (actual,)).fetchall()
            }

            pending_rows = conn.execute(
                "SELECT * FROM staging_candidates WHERE repo_id = ? AND state = 'pending'",
                (actual,),
            ).fetchall()

            ttl_cutoff_s: float | None = (
                float(max_age_seconds)
                if max_age_seconds is not None
                else (float(ttl_days) * 86400.0 if ttl_days is not None else None)
            )

            for r in pending_rows:
                fp = str(r["fingerprint"])
                payload = json.loads(r["payload_json"])

                # 1. Auto-reconcile if target node was already verified/retracted in main graph
                sat_nid = self._is_candidate_already_satisfied_in_graph(payload, nodes_by_id)
                if sat_nid:
                    conn.execute(
                        """
                        UPDATE staging_candidates
                        SET state = 'applied', updated_at = ?, resolved_at = ?, resolved_by = 'rgraph-gc',
                            resolved_node_id = ?, resolution_action = 'auto_reconcile',
                            resolution_note = 'rgraph gc 自动核销：目标节点在主图谱已处于 verified/retracted'
                        WHERE repo_id = ? AND fingerprint = ?
                        """,
                        (now, now, sat_nid, actual, fp),
                    )
                    reconciled += 1
                    continue

                # 2. Expire if referenced source file was deleted from target repo
                cfile = r["file"]
                if file_idx is not None and cfile and file_idx.resolve(str(cfile)) is None:
                    conn.execute(
                        """
                        UPDATE staging_candidates
                        SET state = 'expired', updated_at = ?, resolved_at = ?, resolved_by = 'rgraph-gc',
                            resolution_action = 'expire_missing_file',
                            resolution_note = ?
                        WHERE repo_id = ? AND fingerprint = ?
                        """,
                        (now, now, f"目标源码文件 {cfile} 已不存在，自动过期", actual, fp),
                    )
                    expired_missing += 1
                    continue

                # 3. Expire by TTL
                age_s = now - float(r["updated_at"] or r["created_at"] or now)
                exp_at = float(r["expires_at"]) if r["expires_at"] is not None else None
                is_ttl_expired = (ttl_cutoff_s is not None and age_s >= ttl_cutoff_s) or (
                    max_age_seconds is None and exp_at is not None and now >= exp_at
                )
                if is_ttl_expired:
                    conn.execute(
                        """
                        UPDATE staging_candidates
                        SET state = 'expired', updated_at = ?, resolved_at = ?, resolved_by = 'rgraph-gc',
                            resolution_action = 'expire_ttl',
                            resolution_note = '超过候选驻留 TTL 期限未签批，自动转为 expired'
                        WHERE repo_id = ? AND fingerprint = ?
                        """,
                        (now, now, actual, fp),
                    )
                    expired_ttl += 1

            # 4. Purge old terminal rows (`applied`, `discarded`, `expired`) if requested
            if purge_all_terminal:
                cur = conn.execute(
                    "DELETE FROM staging_candidates WHERE repo_id = ? AND state IN ('applied', 'discarded', 'expired')",
                    (actual,),
                )
                purged = cur.rowcount
            elif purge_terminal_days is not None:
                cutoff_ts = now - float(purge_terminal_days) * 86400.0
                cur = conn.execute(
                    """
                    DELETE FROM staging_candidates
                    WHERE repo_id = ? AND state IN ('applied', 'discarded', 'expired')
                      AND COALESCE(resolved_at, updated_at) <= ?
                    """,
                    (actual, cutoff_ts),
                )
                purged = cur.rowcount

            # 5. Archive/remove superseded `patch-*.yaml` files whose candidates have 0 pending items left
            if patches_dir and Path(patches_dir).is_dir():
                pdir = Path(patches_dir)
                known_fps = {
                    str(row["fingerprint"]): str(row["state"])
                    for row in conn.execute(
                        "SELECT fingerprint, state FROM staging_candidates WHERE repo_id = ?",
                        (actual,),
                    ).fetchall()
                }
                for pf in sorted(pdir.glob("patch-*.yaml")):
                    pdata = yaml.safe_load(pf.read_text(encoding="utf-8")) or {}
                    all_c = [
                        *(pdata.get("question_candidates") or []),
                        *(pdata.get("defect_candidates") or []),
                        *(pdata.get("guard_candidates") or []),
                    ]
                    if not all_c:
                        continue
                    fps = [compute_candidate_fingerprint(c) for c in all_c]
                    if all(fp in known_fps and known_fps[fp] != "pending" for fp in fps):
                        if delete_archived_patches:
                            pf.unlink(missing_ok=True)
                        else:
                            arch_dir = pdir / "archived_patches"
                            arch_dir.mkdir(parents=True, exist_ok=True)
                            shutil.move(str(pf), str(arch_dir / pf.name))
                        archived_patches.append(pf.name)

        # Run VACUUM outside transaction block to compact SQLite pages
        with self._connect() as conn_vac:
            conn_vac.isolation_level = None
            conn_vac.execute("VACUUM")

        counts = self.staging_counts(actual)
        return {
            "repo_id": actual,
            "reconciled_applied": reconciled,
            "expired_by_ttl": expired_ttl,
            "expired_missing_file": expired_missing,
            "purged_terminal_rows": purged,
            "archived_patch_files": archived_patches,
            "counts_by_state": counts["by_state"],
            "pending_by_bucket": counts["pending_by_bucket"],
        }

    # ── Core GraphStore Protocol Implementation ──────────────────────────────

    def _get_router(self, conn: sqlite3.Connection, actual_repo: str, requested_repo: str) -> DomainRouter:
        row = conn.execute("SELECT router_json FROM routes WHERE repo_id = ?", (actual_repo,)).fetchone()
        if row and row["router_json"]:
            return DomainRouter(json.loads(row["router_json"]))
        return self._fallback_routers.get(requested_repo) or self._fallback_routers.get(actual_repo) or DomainRouter()

    def get_node(self, repo_id: str, node_id: str) -> dict[str, Any] | None:
        with self._connect() as conn:
            actual = self._resolve_repo_id(conn, repo_id)
            row = conn.execute(
                "SELECT raw_json FROM nodes WHERE repo_id = ? AND id = ?",
                (actual, node_id),
            ).fetchone()
            return json.loads(row["raw_json"]) if row else None

    def list_nodes(self, repo_id: str | None = None) -> list[dict[str, Any]]:
        with self._connect() as conn:
            actual = self._resolve_repo_id(conn, repo_id)
            rows = conn.execute(
                "SELECT raw_json FROM nodes WHERE repo_id = ? ORDER BY ord ASC",
                (actual,),
            ).fetchall()
            return [json.loads(r["raw_json"]) for r in rows]

    def resolve_domains(
        self,
        repo_id: str,
        file_paths: Iterable[str],
        symbols: Iterable[str] = (),
        attack_class: str | None = None,
    ) -> list[str]:
        with self._connect() as conn:
            actual = self._resolve_repo_id(conn, repo_id)
            router = self._get_router(conn, actual, repo_id)
            resolved = router.resolve(file_paths, symbols, attack_class=attack_class)
            if resolved:
                return resolved
            rows = conn.execute(
                "SELECT DISTINCT domain FROM nodes WHERE repo_id = ? ORDER BY ord ASC",
                (actual,),
            ).fetchall()
            return [str(r["domain"]) for r in rows if r["domain"]]

    def transitive_closure(self, repo_id: str, seed_ids: Iterable[str]) -> list[str]:
        """Compute upstream premise closure via SQLite WITH RECURSIVE CTE and topologically order."""
        seed_list = [str(s) for s in seed_ids if s]
        if not seed_list:
            return []
        with self._connect() as conn:
            actual = self._resolve_repo_id(conn, repo_id)
            placeholders = ",".join("?" for _ in seed_list)
            cte_sql = f"""
            WITH RECURSIVE ancestor_closure(id) AS (
                SELECT id FROM nodes WHERE repo_id = ? AND id IN ({placeholders})
                UNION
                SELECT e.dep_id
                FROM edges e
                JOIN ancestor_closure ac ON e.src_id = ac.id
                WHERE e.repo_id = ?
            )
            SELECT n.id, n.raw_json
            FROM nodes n
            JOIN ancestor_closure ac ON n.id = ac.id
            WHERE n.repo_id = ?
            """
            rows = conn.execute(cte_sql, [actual, *seed_list, actual, actual]).fetchall()
            by_id = {str(r["id"]): json.loads(r["raw_json"]) for r in rows}
            return YAMLGraphStore._topo_sort(set(by_id.keys()), by_id)

    def export_topological_slice(
        self,
        repo_id: str,
        domains: Iterable[str] | None = None,
        seed_node_ids: Iterable[str] | None = None,
        statuses: Iterable[str] | None = None,
        max_nodes: int = 80,
    ) -> str:
        with self._connect() as conn:
            actual = self._resolve_repo_id(conn, repo_id)
            g_row = conn.execute("SELECT * FROM graphs WHERE repo_id = ?", (actual,)).fetchone()

            seeds: set[str] = set()
            if seed_node_ids:
                s_list = [str(s) for s in seed_node_ids]
                if s_list:
                    ph = ",".join("?" for _ in s_list)
                    found = conn.execute(
                        f"SELECT id FROM nodes WHERE repo_id = ? AND id IN ({ph})",
                        [actual, *s_list],
                    ).fetchall()
                    seeds.update(str(r["id"]) for r in found)

            if domains is not None or not seeds:
                clauses = ["repo_id = ?", "kind != 'question'"]
                params: list[Any] = [actual]
                if domains is not None:
                    dom_list = [str(d) for d in domains]
                    if not dom_list:
                        return ""
                    clauses.append(f"domain IN ({','.join('?' for _ in dom_list)})")
                    params.extend(dom_list)
                if statuses is not None:
                    st_list = [str(s) for s in statuses]
                    if not st_list:
                        return ""
                    clauses.append(f"status IN ({','.join('?' for _ in st_list)})")
                    params.extend(st_list)
                q = f"SELECT id FROM nodes WHERE {' AND '.join(clauses)}"
                seeds.update(str(r["id"]) for r in conn.execute(q, params).fetchall())

            if not seeds:
                return ""

            ordered_ids = self.transitive_closure(actual, seeds)
            all_rows = conn.execute(
                "SELECT id, raw_json FROM nodes WHERE repo_id = ?",
                (actual,),
            ).fetchall()
            by_id = {str(r["id"]): json.loads(r["raw_json"]) for r in all_rows}

            truncated_count = 0
            if max_nodes > 0 and len(ordered_ids) > max_nodes:
                truncated_count = len(ordered_ids) - max_nodes
                ordered_ids = ordered_ids[:max_nodes]

            return format_topological_markdown(
                title=str(g_row["title"]),
                source_label=f"{self.db_path.name}:{actual}",
                scope_question=g_row["scope_question"],
                ordered_ids=ordered_ids,
                by_id=by_id,
                truncated_count=truncated_count,
            )

    def _index_nodes_symbols_and_fts(
        self,
        conn: sqlite3.Connection,
        repo_id: str,
        nodes: Iterable[dict[str, Any]],
    ) -> None:
        from .retrieval import extract_node_index_symbols

        for n in nodes:
            if not isinstance(n, dict) or "id" not in n:
                continue
            nid = str(n["id"])
            for sym, fld in extract_node_index_symbols(n):
                conn.execute(
                    """
                    INSERT OR IGNORE INTO node_symbols (repo_id, symbol, symbol_low, node_id, source_field)
                    VALUES (?, ?, ?, ?, ?)
                    """,
                    (repo_id, sym, sym.lower().rstrip("_"), nid, fld),
                )
            if self._fts5_enabled:
                conn.execute(
                    """
                    INSERT INTO nodes_fts (repo_id, node_id, domain, title, statement, evidence)
                    VALUES (?, ?, ?, ?, ?, ?)
                    """,
                    (
                        repo_id,
                        nid,
                        str(n.get("domain") or ""),
                        str(n.get("title") or ""),
                        str(n.get("statement") or ""),
                        str(n.get("evidence") or ""),
                    ),
                )

    def _query_fts5_scores(
        self,
        conn: sqlite3.Connection,
        actual_repo: str,
        query_text: str,
    ) -> dict[str, float]:
        if not self._fts5_enabled or not query_text.strip():
            return {}
        from .retrieval import SYMBOL_STOPWORDS

        raw_tokens = re.findall(r"[A-Za-z_][A-Za-z0-9_]{2,}|[\u4e00-\u9fff]{2,6}", query_text)
        terms: list[str] = []
        seen: set[str] = set()
        en_stop = {"the", "and", "for", "with", "from", "that", "this", "not", "are", "was", "were", "has", "have", "can", "may", "must"}
        for tok in raw_tokens:
            low = tok.lower().rstrip("_")
            if low in SYMBOL_STOPWORDS or low in en_stop or low in seen:
                continue
            seen.add(low)
            terms.append(tok.replace('"', ""))
            if len(terms) >= 18:
                break
        if not terms:
            return {}
        fts_expr = " OR ".join(f'"{t}"' for t in terms)
        try:
            rows = conn.execute(
                """
                SELECT node_id, bm25(nodes_fts) AS bscore
                FROM nodes_fts
                WHERE nodes_fts MATCH ? AND repo_id = ?
                ORDER BY bscore ASC
                LIMIT 50
                """,
                (fts_expr, actual_repo),
            ).fetchall()
        except sqlite3.OperationalError:
            return {}
        if not rows:
            return {}
        raw_pos = {str(r["node_id"]): max(0.05, -float(r["bscore"] or 0.0)) for r in rows}
        max_v = max(raw_pos.values()) or 1.0
        return {nid: 5.5 * (val / max_v) for nid, val in raw_pos.items()}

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
        from .retrieval import score_and_pack_nodes

        with self._connect() as conn:
            actual = self._resolve_repo_id(conn, repo_id)
            g_row = conn.execute("SELECT * FROM graphs WHERE repo_id = ?", (actual,)).fetchone()
            node_rows = conn.execute(
                "SELECT raw_json FROM nodes WHERE repo_id = ? ORDER BY ord ASC",
                (actual,),
            ).fetchall()
            nodes = [json.loads(r["raw_json"]) for r in node_rows]

            # Lazy backfill for pre-existing `.sqlite3` files compiled before `node_symbols` / `nodes_fts`
            sym_cnt = conn.execute(
                "SELECT COUNT(*) AS c FROM node_symbols WHERE repo_id = ?", (actual,)
            ).fetchone()["c"]
            if sym_cnt == 0 and nodes:
                self._index_nodes_symbols_and_fts(conn, actual, nodes)

            sym_index: dict[str, list[tuple[str, str]]] = {}
            for sr in conn.execute(
                "SELECT symbol_low, node_id, source_field FROM node_symbols WHERE repo_id = ?",
                (actual,),
            ).fetchall():
                sym_index.setdefault(str(sr["symbol_low"]), []).append(
                    (str(sr["node_id"]), str(sr["source_field"]))
                )

            router = self._get_router(conn, actual, repo_id)
            routed = router.resolve(file_paths, symbols, attack_class=attack_class)
            combined_q = " ".join([query, *[str(s) for s in symbols if s], str(attack_class or "")])
            fts_scores = self._query_fts5_scores(conn, actual, combined_q)

            return score_and_pack_nodes(
                title=str(g_row["title"]) if g_row else actual,
                source_label=f"{self.db_path.name}:{actual}",
                scope_question=g_row["scope_question"] if g_row else None,
                nodes=nodes,
                routed_domains=routed,
                stage=stage,
                query=query,
                file_paths=file_paths,
                symbols=symbols,
                source_root=source_root,
                focus_lines=focus_lines,
                fts_scores=fts_scores,
                symbol_index=sym_index,
                max_nodes=max_nodes,
                max_chars=max_chars,
            )

    def list_unverified_assertions(
        self,
        repo_id: str,
        domains: Iterable[str] | None = None,
    ) -> list[dict[str, Any]]:
        with self._connect() as conn:
            actual = self._resolve_repo_id(conn, repo_id)
            clauses = [
                "repo_id = ?",
                "kind = 'inference'",
                "(status IN ('unverified', 'conditional') OR drift_status IN ('stale', 'upstream_stale'))",
            ]
            params: list[Any] = [actual]
            if domains is not None:
                dom_list = [str(d) for d in domains]
                if not dom_list:
                    return []
                clauses.append(f"domain IN ({','.join('?' for _ in dom_list)})")
                params.extend(dom_list)
            rows = conn.execute(
                f"SELECT id, raw_json FROM nodes WHERE {' AND '.join(clauses)} ORDER BY ord ASC",
                params,
            ).fetchall()
            all_by_id = {
                str(r["id"]): json.loads(r["raw_json"])
                for r in conn.execute("SELECT id, raw_json FROM nodes WHERE repo_id = ?", (actual,)).fetchall()
            }
            results: list[dict[str, Any]] = []
            for r in rows:
                nid = str(r["id"])
                closure = self.transitive_closure(actual, [nid])
                results.append({
                    "node": json.loads(r["raw_json"]),
                    "premise_chain": [all_by_id[cid] for cid in closure if cid != nid],
                })
            return results

    def get_impacted_downstream(self, repo_id: str, node_id: str) -> list[str]:
        """Compute reverse downstream blast radius via SQLite WITH RECURSIVE CTE."""
        with self._connect() as conn:
            actual = self._resolve_repo_id(conn, repo_id)
            cte_sql = """
            WITH RECURSIVE downstream_impact(id) AS (
                SELECT src_id FROM edges WHERE repo_id = ? AND dep_id = ?
                UNION
                SELECT e.src_id
                FROM edges e
                JOIN downstream_impact di ON e.dep_id = di.id
                WHERE e.repo_id = ?
            )
            SELECT n.id, n.raw_json
            FROM nodes n
            JOIN downstream_impact di ON n.id = di.id
            WHERE n.repo_id = ?
            """
            rows = conn.execute(cte_sql, (actual, node_id, actual, actual)).fetchall()
            by_id = {str(r["id"]): json.loads(r["raw_json"]) for r in rows}
            return YAMLGraphStore._topo_sort(set(by_id.keys()), by_id)

    def stats(self, repo_id: str) -> dict[str, Any]:
        with self._connect() as conn:
            actual = self._resolve_repo_id(conn, repo_id)
            g_row = conn.execute("SELECT * FROM graphs WHERE repo_id = ?", (actual,)).fetchone()
            total_nodes = conn.execute(
                "SELECT COUNT(*) AS c FROM nodes WHERE repo_id = ?", (actual,)
            ).fetchone()["c"]
            total_edges = conn.execute(
                "SELECT COUNT(*) AS c FROM edges WHERE repo_id = ?", (actual,)
            ).fetchone()["c"]

            def _group(col: str) -> dict[str, int]:
                rows = conn.execute(
                    f"SELECT {col} AS k, COUNT(*) AS c FROM nodes WHERE repo_id = ? GROUP BY {col}",
                    (actual,),
                ).fetchall()
                return {str(r["k"]): int(r["c"]) for r in rows}

            st_counts = self.staging_counts(actual)
            return {
                "repo_id": actual,
                "db_path": str(self.db_path),
                "total_nodes": int(total_nodes),
                "total_dep_edges": int(total_edges),
                "by_layer": _group("layer"),
                "by_kind": _group("kind"),
                "by_status": _group("status"),
                "by_drift_status": _group("drift_status"),
                "by_domain": _group("domain"),
                "staging_by_state": st_counts["by_state"],
                "layers": json.loads(g_row["layer_chain_json"]) if g_row else [],
            }

    def record_review_log(
        self,
        *,
        repo_id: str,
        patch_source: str,
        candidate_id: str,
        action: str,
        resulting_node_id: str | None,
        target_layer: str,
        reviewer: str = "human",
        note: str = "",
    ) -> None:
        now = time.strftime("%Y-%m-%dT%H:%M:%S%z")
        with self._connect() as conn:
            conn.execute(
                """
                INSERT INTO review_audit_log
                (repo_id, patch_source, candidate_id, action, resulting_node_id,
                 target_layer, reviewer, note, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)
                """,
                (
                    repo_id,
                    patch_source,
                    candidate_id,
                    action,
                    resulting_node_id,
                    target_layer,
                    reviewer,
                    note,
                    now,
                ),
            )

    def list_review_logs(self, repo_id: str | None = None) -> list[dict[str, Any]]:
        with self._connect() as conn:
            if repo_id:
                rows = conn.execute(
                    "SELECT * FROM review_audit_log WHERE repo_id = ? ORDER BY log_id DESC",
                    (repo_id,),
                ).fetchall()
            else:
                rows = conn.execute("SELECT * FROM review_audit_log ORDER BY log_id DESC").fetchall()
            return [dict(r) for r in rows]
