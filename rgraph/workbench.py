"""Zero-YAML Visual Knowledge & HITL Workbench — Multi-Experiment & Causal Graph Edition."""

from __future__ import annotations

import json
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlsplit

import yaml

from .review import apply_review_decisions
from .sqlite_store import SQLiteGraphStore
from .store import load_layered_graph

_WORKBENCH_TEMPLATE_PATH = Path(__file__).resolve().parent / "_bundled" / "assets" / "workbench_template.html"

_EXPERIMENT_LABELS: dict[str, tuple[int, str]] = {
    "ohos_bluetooth_automined": (1, "蓝牙通信服务 · 自动建图+分叉实验 (C++)"),
    "ohos_bluetooth": (2, "蓝牙通信服务 · 精编演进全量版 (C++)"),
    "ohos_graphic2d": (3, "2D 渲染合成服务 · 跨仓迁移实验 (C++)"),
    "ohos_request_automined": (4, "后台上传下载调度 · 自动建图实验 (Rust+C++)"),
    "ohos_huks_automined": (5, "通用密钥库 HUKS · 自动建图实验 (纯C+C++)"),
    "ohos_os_account_automined": (6, "系统多用户与账号 · 自动建图实验 (C++/IDL)"),
    "ohos_edm_automined": (7, "企业设备管理 EDM · 自动建图实验 (C++插件)"),
    "ohos_datamgr_automined": (8, "分布式数据管理 · 自动建图实验 (C++/Rust)"),
    "ohos_dlp_perm_automined": (9, "DLP 文档防泄漏沙箱 · 自动建图实验 (C++)"),
}


def _load_workbench_template() -> str:
    return _WORKBENCH_TEMPLATE_PATH.read_text(encoding="utf-8")


_WORKBENCH_HTML_TEMPLATE = _load_workbench_template()


def discover_experiments(graphs_root: str | Path) -> list[dict[str, Any]]:
    """Discover sibling completed experiment graph directories under graphs_root."""
    root = Path(graphs_root).resolve()
    if not root.is_dir():
        return []
    items: list[tuple[int, str, dict[str, Any]]] = []
    for gdir in sorted(root.iterdir()):
        if not gdir.is_dir() or gdir.name.startswith(".") or gdir.name == "common":
            continue
        yamls = sorted(gdir.glob("rg-repo-*.yaml")) or sorted(gdir.glob("rg-*.yaml"))
        if not yamls:
            continue
        yp = yamls[0].resolve()
        db_p = (gdir / "rgraph.sqlite3").resolve() if (gdir / "rgraph.sqlite3").exists() else None
        patch_candidates = sorted(gdir.glob("patch-*.yaml"))
        distilled_p = gdir / "patch-distilled.yaml"
        patch_p = distilled_p.resolve() if distilled_p.exists() else (patch_candidates[0].resolve() if patch_candidates else None)
        routes_p = (gdir / "domain_routes.json").resolve() if (gdir / "domain_routes.json").exists() else None

        lock_repo: Path | None = None
        lock_file = gdir / "anchors.lock.json"
        if lock_file.exists():
            try:
                raw_rr = (json.loads(lock_file.read_text(encoding="utf-8")) or {}).get("repo_root")
                if raw_rr and Path(raw_rr).exists():
                    lock_repo = Path(raw_rr).resolve()
            except Exception:  # noqa: BLE001
                lock_repo = None

        node_cnt = 0
        pending_cnt = 0
        if db_p:
            try:
                st = SQLiteGraphStore(db_p)
                node_cnt = len(st.list_nodes())
                pending_cnt = st.staging_counts()["by_state"].get("pending", 0)
            except Exception:  # noqa: BLE001
                pass
        if node_cnt == 0:
            try:
                merged_g, _ = load_layered_graph(yp)
                node_cnt = len(merged_g.get("nodes") or [])
            except Exception:  # noqa: BLE001
                node_cnt = 0

        if gdir.name in _EXPERIMENT_LABELS:
            order_idx, label = _EXPERIMENT_LABELS[gdir.name]
        else:
            order_idx = 50
            try:
                yraw = yaml.safe_load(yp.read_text(encoding="utf-8")) or {}
                label = str(yraw.get("title") or gdir.name).split("·")[0].strip() or gdir.name
            except Exception:  # noqa: BLE001
                label = gdir.name

        items.append((
            order_idx,
            gdir.name,
            {
                "slug": gdir.name,
                "label": label,
                "node_count": node_cnt,
                "pending_count": pending_cnt,
                "yaml_path": yp,
                "db_path": db_p,
                "patch_path": patch_p,
                "routes_path": routes_p,
                "repo_root": lock_repo,
            },
        ))
    items.sort(key=lambda x: (x[0], x[1]))
    return [it[2] for it in items]


def build_workbench_payload(
    graph_yaml_path: str | Path,
    patch_yaml_path: str | Path | None = None,
    *,
    sqlite_db_path: str | Path | None = None,
    live_server: bool = False,
) -> dict[str, Any]:
    yp = Path(graph_yaml_path).resolve()
    merged, chain = load_layered_graph(yp)
    nodes = list(merged.get("nodes") or [])
    total_edges = sum(len(n.get("deps") or []) for n in nodes)

    drift_summary = {"ok": 0, "shifted": 0, "stale": 0, "upstream_stale": 0, "unanchored": len(nodes)}
    candidates: list[dict[str, Any]] = []
    archived_candidates: list[dict[str, Any]] = []
    inv_cnt = q_cnt = d_cnt = g_cnt = 0
    patch_id = "sqlite_staging"
    logs: list[dict[str, Any]] = []

    pdata: dict[str, Any] = {}
    if patch_yaml_path and Path(patch_yaml_path).exists():
        pp = Path(patch_yaml_path).resolve()
        patch_id = pp.stem
        pdata = yaml.safe_load(pp.read_text(encoding="utf-8")) or {}

    eff_db = Path(sqlite_db_path).resolve() if (sqlite_db_path and Path(sqlite_db_path).exists()) else (
        (yp.parent / "rgraph.sqlite3").resolve() if (yp.parent / "rgraph.sqlite3").exists() else None
    )

    if eff_db and eff_db.exists():
        db = SQLiteGraphStore(eff_db)
        db_nodes_by_id = {str(dn["id"]): dn for dn in db.list_nodes()}
        for n in nodes:
            dn = db_nodes_by_id.get(str(n["id"]))
            if dn:
                if dn.get("drift_status"):
                    n["drift_status"] = dn["drift_status"]
                if dn.get("drift_note"):
                    n["drift_note"] = dn["drift_note"]
        drift_summary = db.drift_summary()

        st_info = db.staging_counts()
        if sum(st_info["by_state"].values()) == 0 and pdata:
            db.upsert_staging_patch(None, pdata)
            st_info = db.staging_counts()

        if sum(st_info["by_state"].values()) > 0:
            candidates = db.list_staging_candidates(states=("pending",))
            archived_candidates = db.list_staging_candidates(states=("applied", "discarded", "expired"))
            inv_cnt = st_info["pending_by_bucket"].get("invariants", 0)
            q_cnt = st_info["pending_by_bucket"]["questions"]
            d_cnt = st_info["pending_by_bucket"]["defects"]
            g_cnt = st_info["pending_by_bucket"]["guards"]
        logs = db.list_review_logs()
    else:
        lock_sidecar = yp.parent / "anchors.lock.json"
        if lock_sidecar.exists():
            try:
                ldata = json.loads(lock_sidecar.read_text(encoding="utf-8"))
                locked_ids = set((ldata.get("nodes") or {}).keys())
                ok_c = 0
                for n in nodes:
                    if str(n["id"]) in locked_ids:
                        n["drift_status"] = "ok"
                        ok_c += 1
                drift_summary = {
                    "ok": ok_c,
                    "shifted": 0,
                    "stale": 0,
                    "upstream_stale": 0,
                    "unanchored": len(nodes) - ok_c,
                }
            except Exception:  # noqa: BLE001
                pass

    if not candidates and not archived_candidates and pdata:
        for inv in pdata.get("invariant_candidates") or []:
            candidates.append({**inv, "_bucket": "inv", "state": "pending"})
            inv_cnt += 1
        for q in pdata.get("question_candidates") or []:
            candidates.append({**q, "_bucket": "q", "state": "pending"})
            q_cnt += 1
        for d in pdata.get("defect_candidates") or []:
            candidates.append({**d, "_bucket": "def", "state": "pending"})
            d_cnt += 1
        for g in pdata.get("guard_candidates") or []:
            candidates.append({**g, "_bucket": "grd", "state": "pending"})
            g_cnt += 1
        for ar in pdata.get("resolved_archive") or []:
            b_guess = "q" if ar.get("candidate_type") == "unresolved_question" else (
                "grd" if "guard" in str(ar.get("candidate_type", "")) or "fp" in str(ar.get("candidate_type", "")) else "def"
            )
            archived_candidates.append({**ar, "_bucket": b_guess})

    exp_catalog = [
        {
            "slug": e["slug"],
            "label": e["label"],
            "node_count": e["node_count"],
            "pending_count": e["pending_count"],
        }
        for e in discover_experiments(yp.parent.parent)
    ]

    return {
        "title": merged.get("title") or yp.stem,
        "current_graph_slug": yp.parent.name,
        "experiments": exp_catalog,
        "version": merged.get("version") or 1,
        "layers": chain,
        "nodes": nodes,
        "total_edges": total_edges,
        "drift_summary": drift_summary,
        "patch_id": patch_id,
        "candidates": candidates,
        "archived_candidates": archived_candidates,
        "counts": {"invariants": inv_cnt, "questions": q_cnt, "defects": d_cnt, "guards": g_cnt},
        "sync_meta": (
            json.loads((yp.parent / "sync_meta.json").read_text(encoding="utf-8"))
            if (yp.parent / "sync_meta.json").exists()
            else {}
        ),
        "review_logs": logs,
        "live_server": live_server,
    }


def render_workbench_html(
    graph_yaml_path: str | Path,
    out_html_path: str | Path,
    *,
    patch_yaml_path: str | Path | None = None,
    sqlite_db_path: str | Path | None = None,
    live_server: bool = False,
) -> Path:
    payload = build_workbench_payload(
        graph_yaml_path,
        patch_yaml_path,
        sqlite_db_path=sqlite_db_path,
        live_server=live_server,
    )
    html = (
        _load_workbench_template()
        .replace("__TITLE__", str(payload["title"]))
        .replace("__WORKBENCH_JSON__", json.dumps(payload, ensure_ascii=False).replace("</", "<\\/"))
    )
    out = Path(out_html_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(html, encoding="utf-8")
    return out


def serve_workbench(
    *,
    graph_yaml_path: str | Path,
    patch_yaml_path: str | Path | None = None,
    sqlite_db_path: str | Path | None = None,
    routes_path: str | Path | None = None,
    repo_root: str | Path | None = None,
    repo_id: str | None = None,
    host: str = "127.0.0.1",
    port: int = 8765,
) -> None:
    """Start a zero-dependency local HTTP review workbench with multi-experiment switching."""
    root_yaml = Path(graph_yaml_path).resolve()
    patch_yaml = Path(patch_yaml_path).resolve() if patch_yaml_path else None
    graphs_root = root_yaml.parent.parent

    def _resolve_req_ctx(raw_url: str) -> tuple[str, dict[str, Any]]:
        sp = urlsplit(raw_url)
        q_slug = (parse_qs(sp.query).get("graph") or [""])[0].strip()
        by_slug = {e["slug"]: e for e in discover_experiments(graphs_root)}
        if q_slug and q_slug in by_slug:
            e = by_slug[q_slug]
            return sp.path, {
                "yaml": e["yaml_path"],
                "patch": e["patch_path"],
                "db": e["db_path"],
                "routes": e["routes_path"],
                "repo_root": e["repo_root"],
                "repo_id": e["slug"],
            }
        def_e = by_slug.get(root_yaml.parent.name, {})
        return sp.path, {
            "yaml": root_yaml,
            "patch": patch_yaml or def_e.get("patch_path"),
            "db": Path(sqlite_db_path).resolve() if sqlite_db_path else def_e.get("db_path"),
            "routes": Path(routes_path).resolve() if routes_path else def_e.get("routes_path"),
            "repo_root": Path(repo_root).resolve() if repo_root else def_e.get("repo_root"),
            "repo_id": repo_id or root_yaml.parent.name,
        }

    class Handler(BaseHTTPRequestHandler):
        def do_GET(self) -> None:  # noqa: N802
            route_path, ctx = _resolve_req_ctx(self.path)
            if route_path.startswith("/api/invariants"):
                payload = build_workbench_payload(ctx["yaml"], ctx["patch"], sqlite_db_path=ctx["db"], live_server=True)
                invs = [n for n in payload["nodes"] if n.get("kind") == "inference" and n.get("derivation") == "defeasible"]
                out_b = json.dumps({
                    "title": payload["title"],
                    "graph": payload["current_graph_slug"],
                    "sync_meta": payload.get("sync_meta") or {},
                    "invariants_count": len(invs),
                    "invariants": invs,
                    "pending_candidates_count": len(payload["candidates"]),
                }, ensure_ascii=False, indent=2).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "application/json; charset=utf-8")
                self.send_header("Content-Length", str(len(out_b)))
                self.end_headers()
                self.wfile.write(out_b)
                return
            payload = build_workbench_payload(ctx["yaml"], ctx["patch"], sqlite_db_path=ctx["db"], live_server=True)
            body = (
                _load_workbench_template()
                .replace("__TITLE__", str(payload["title"]))
                .replace("__WORKBENCH_JSON__", json.dumps(payload, ensure_ascii=False).replace("</", "<\\/"))
                .encode("utf-8")
            )
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self) -> None:  # noqa: N802
            route_path, ctx = _resolve_req_ctx(self.path)
            if route_path not in ("/api/apply-review", "/api/gc-staging"):
                self.send_error(404)
                return
            length = int(self.headers.get("Content-Length") or "0")
            raw = self.rfile.read(length).decode("utf-8") if length > 0 else "{}"
            try:
                req = json.loads(raw or "{}")
                if route_path == "/api/gc-staging":
                    if not ctx["db"]:
                        raise ValueError("未找到当前实验的 SQLite 数据库，无法运行在线 GC")
                    res = SQLiteGraphStore(ctx["db"]).gc_staging(
                        repo_id=ctx["repo_id"],
                        repo_root=ctx["repo_root"],
                        patches_dir=ctx["yaml"].parent,
                    )
                else:
                    res = apply_review_decisions(
                        root_yaml_path=ctx["yaml"],
                        patch_yaml_path=ctx["patch"],
                        decisions=req.get("decisions") or [],
                        sqlite_db_path=ctx["db"],
                        routes_path=ctx["routes"],
                        repo_root=ctx["repo_root"],
                        repo_id=ctx["repo_id"],
                    )
                resp_bytes = json.dumps(res, ensure_ascii=False).encode("utf-8")
                self.send_response(200)
            except Exception as exc:  # noqa: BLE001
                resp_bytes = json.dumps({"error": str(exc)}, ensure_ascii=False).encode("utf-8")
                self.send_response(400)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(resp_bytes)))
            self.end_headers()
            self.wfile.write(resp_bytes)

        def log_message(self, fmt: str, *args: Any) -> None:
            return

    srv = ThreadingHTTPServer((host, port), Handler)
    print(f"rgraph Business Workbench listening on http://{host}:{port}")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        srv.server_close()
