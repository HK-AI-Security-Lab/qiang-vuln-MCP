"""CLI entry point for the rgraph Domain Reasoning Graph module."""

from __future__ import annotations

import argparse
import json
import sys
import tempfile
from pathlib import Path

import yaml

from .distill import distill_ab_results
from .drift import build_anchor_locks, check_anchor_drift
from .events import load_audit_events, write_events_jsonl
from .review import apply_review_decisions
from .miner import mine_l2_invariants, sync_kanban_snapshot
from .scaffold import init_repository_scaffold
from .scanner import DEFAULT_SCANNER_REGISTRY, OhosCppScanner
from .skill_bridge import DEFAULT_SKILL_ROOT, render_html, run_skill_script, validate_yaml
from .sqlite_store import SQLiteGraphStore
from .store import load_layered_graph, open_graph_store
from .tasks import export_hunt_tasks, write_hunt_tasks_jsonl
from .workbench import render_workbench_html, serve_workbench


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="rgraph", description="Domain Reasoning Graph builder, SQLite compiler & HITL workbench")
    sub = ap.add_subparsers(dest="cmd", required=True)

    p_init = sub.add_parser("init", help="One-command onboarding scaffold: auto-scan, generate routes/L2/SQLite & Miro board")
    p_init.add_argument("--repo", type=Path, required=True, help="Target repository root to onboard")
    p_init.add_argument("--out-dir", type=Path, default=None, help="Output scaffold directory (defaults to ./<repo-slug>)")
    p_init.add_argument("--extends", type=str, default="auto", help="Base layer: auto | ohos-sa | core | none | <path.yaml>")
    p_init.add_argument("--repo-id", type=str, default=None, help="Custom repository slug/ID")
    p_init.add_argument("--plugin", type=str, default="auto", help="ScannerPlugin ID (default: auto)")
    p_init.add_argument("--probe-yaml", type=Path, default=None, help="Custom declarative YAML regex probe file")
    p_init.add_argument("--seed-max-mechanisms", type=int, default=6)
    p_init.add_argument("--seed-max-gaps", type=int, default=6)
    p_init.add_argument("--empty", action="store_true", help="Generate minimal valid L2 skeleton without gap seeds")
    p_init.add_argument("--overwrite", action="store_true", help="Overwrite existing scaffold L2 YAML if present")
    p_init.add_argument("--mine", action="store_true", help="Automatically call LLM via API key to extract Category-2 L2 business invariants & sync Kanban")
    p_init.add_argument("--mine-mode", type=str, default="auto", choices=["auto", "staging"], help="Commit mined invariants directly (auto) or push to staging queue (staging)")
    p_init.add_argument("--concurrency", type=int, default=8, help="Concurrent LLM workers for invariant mining")
    p_init.add_argument("--max-subsystems", type=int, default=6, help="Maximum business subsystems to mine")
    p_init.add_argument("--env-file", type=Path, default=None, help="Optional .env file containing RGRAPH_API_KEY / OPENAI_API_KEY")
    p_init.add_argument("--model", type=str, default=None, help="LLM model name (overrides RGRAPH_MODEL / OPENAI_MODEL)")
    p_init.add_argument("--base-url", type=str, default=None, help="OpenAI-compatible base URL")

    p_mine = sub.add_parser("mine", help="Automatically extract Category-2 L2 business invariants via concurrent LLM comparison & sync Kanban")
    p_mine.add_argument("--repo", type=Path, required=True, help="Target repository source root")
    p_mine.add_argument("--yaml", type=Path, required=True, help="Target L2 rg-repo-*.yaml")
    p_mine.add_argument("--routes", type=Path, default=None)
    p_mine.add_argument("--db", type=Path, default=None)
    p_mine.add_argument("--mode", type=str, default="auto", choices=["auto", "staging"], help="auto: write directly to L2 YAML; staging: push CAND-INV-* cards to Kanban review queue")
    p_mine.add_argument("--concurrency", type=int, default=8, help="Concurrent LLM requests (default: 8)")
    p_mine.add_argument("--max-subsystems", type=int, default=6, help="Max subsystems to compare")
    p_mine.add_argument("--plugin", type=str, default="auto")
    p_mine.add_argument("--probe-yaml", type=Path, default=None)
    p_mine.add_argument("--env-file", type=Path, default=None)
    p_mine.add_argument("--model", type=str, default=None)
    p_mine.add_argument("--base-url", type=str, default=None)
    p_mine.add_argument("--api-key", type=str, default=None)

    p_sync = sub.add_parser("sync-board", help="Sync Pre-Audit or Post-Audit invariant digest & refresh rgraph-workbench.html Kanban")
    p_sync.add_argument("--yaml", type=Path, required=True)
    p_sync.add_argument("--db", type=Path, default=None)
    p_sync.add_argument("--patch", type=Path, default=None)
    p_sync.add_argument("--phase", type=str, default="挖前基线已同步 (Pre-Audit Synced)")
    p_init.add_argument("--skill-root", type=Path, default=DEFAULT_SKILL_ROOT)

    p_probes = sub.add_parser("probes", help="List registered ScannerPlugins or preview auto-detection scores on a repo")
    p_probes.add_argument("--detect-repo", type=Path, default=None, help="Optional repository path to score against all plugins")

    p_scan = sub.add_parser("scan", help="Run pluggable repository mechanism & gap probe (auto-detects C++/Java/Go or YAML)")
    p_scan.add_argument("--repo", type=Path, required=True, help="Target repository root")
    p_scan.add_argument("--out", type=Path, required=True, help="Output JSON report path")
    p_scan.add_argument("--plugin", type=str, default="auto", help="ScannerPlugin ID (auto | ohos-cpp-sa | java-service | go-service | generic-fallback)")
    p_scan.add_argument("--probe-yaml", type=Path, default=None, help="Optional declarative YAML custom probe")

    p_val = sub.add_parser("validate", help="Run structural validation (rg_validate) + soft lint (rg_audit) across L0->L1->L2")
    p_val.add_argument("--yaml", type=Path, required=True)
    p_val.add_argument("--skill-root", type=Path, default=DEFAULT_SKILL_ROOT)
    p_val.add_argument("--strict-audit", action="store_true")

    p_flat = sub.add_parser("flatten", help="Compile multi-layer (L0->L1->L2 extends) YAML into a standalone merged YAML")
    p_flat.add_argument("--yaml", type=Path, required=True)
    p_flat.add_argument("--out", type=Path, required=True)
    p_flat.add_argument("--strip-layer-meta", action="store_true")

    p_db = sub.add_parser("build-db", help="Compile multi-layer YAML + routes into single-file SQLiteGraphStore (.sqlite3)")
    p_db.add_argument("--yaml", type=Path, required=True)
    p_db.add_argument("--routes", type=Path, default=None)
    p_db.add_argument("--repo-id", type=str, default="ohos-bluetooth")
    p_db.add_argument("--repo", type=Path, default=None, help="Optional target repo root to lock code anchors simultaneously")
    p_db.add_argument("--lock-file", type=Path, default=None, help="Optional anchors.lock.json output path")
    p_db.add_argument("--db", type=Path, required=True)

    p_drift = sub.add_parser("check-drift", help="Lock or verify C/C++ code snippet anchors and detect stale invariants")
    p_drift.add_argument("--yaml", type=Path, required=True, help="Root L2 graph YAML")
    p_drift.add_argument("--repo", type=Path, required=True, help="Target C/C++ repository root")
    p_drift.add_argument("--db", type=Path, default=None, help="Optional rgraph.sqlite3 to persist/read anchor locks & stale status")
    p_drift.add_argument("--repo-id", type=str, default=None)
    p_drift.add_argument("--lock-file", type=Path, default=None, help="Sidecar lock JSON (defaults to <yaml_dir>/anchors.lock.json)")
    p_drift.add_argument("--lock", action="store_true", help="Compute and lock baseline snippet SHA-256 hashes from current repo")
    p_drift.add_argument("--relocate-yaml", action="store_true", help="Auto-update shifted line numbers in YAML evidence")
    p_drift.add_argument("--downgrade-yaml", action="store_true", help="Transactionally downgrade stale verified nodes in YAML")
    p_drift.add_argument("--fail-on-drift", action="store_true", help="Exit with code 2 if any stale node is detected")
    p_drift.add_argument("--skill-root", type=Path, default=DEFAULT_SKILL_ROOT)

    p_gc = sub.add_parser("gc", help="Garbage-collect staging candidates: reconcile graph, expire by TTL/dead-file, archive patches")
    p_gc.add_argument("--db", type=Path, required=True, help="Path to rgraph.sqlite3")
    p_gc.add_argument("--repo-id", type=str, default=None)
    p_gc.add_argument("--ttl-days", type=float, default=30.0, help="Expire pending candidates unreviewed beyond N days (default: 30)")
    p_gc.add_argument("--max-age-seconds", type=float, default=None, help="Override TTL in seconds (useful for immediate expiry/tests)")
    p_gc.add_argument("--repo", type=Path, default=None, help="Optional target repo root to expire candidates pointing to deleted files")
    p_gc.add_argument("--purge-days", type=float, default=None, help="Delete applied/discarded/expired rows older than N days")
    p_gc.add_argument("--purge-terminal", action="store_true", help="Delete all terminal (applied/discarded/expired) rows immediately")
    p_gc.add_argument("--patches-dir", type=Path, default=None, help="Directory to archive fully-resolved patch-*.yaml files")
    p_gc.add_argument("--delete-archived-patches", action="store_true", help="Delete superseded patch-*.yaml files instead of archiving")

    p_slice = sub.add_parser("slice", help="Export stage-aware ranked topological Markdown slice from YAML or SQLite store")
    p_slice.add_argument("--yaml", type=Path, default=None, help="YAML or .sqlite3 graph path")
    p_slice.add_argument("--db", type=Path, default=None, help="Alternative .sqlite3 graph path")
    p_slice.add_argument("--routes", type=Path, default=None)
    p_slice.add_argument("--file", action="append", default=[])
    p_slice.add_argument("--symbol", action="append", default=[])
    p_slice.add_argument("--domain", action="append", default=[])
    p_slice.add_argument("--stage", type=str, default="hunt", choices=["hunt", "validate", "trace"])
    p_slice.add_argument("--query", type=str, default="", help="Focal task hint, symbol, or finding snippet for ranked recall")
    p_slice.add_argument("--repo", type=Path, default=None, help="Optional target repo root for +/-60 line focal window extraction")
    p_slice.add_argument("--attack-class", type=str, default=None)
    p_slice.add_argument("--max-nodes", type=int, default=45)
    p_slice.add_argument("--max-chars", type=int, default=12000)

    p_tasks = sub.add_parser("export-tasks", help="Export unverified deductive assertions as TheHive HuntTasks")
    p_tasks.add_argument("--yaml", type=Path, required=True, help="YAML or .sqlite3 graph path")
    p_tasks.add_argument("--routes", type=Path, default=None)
    p_tasks.add_argument("--repo-root", type=Path, default=None)
    p_tasks.add_argument("--out", type=Path, required=True)

    p_render = sub.add_parser("render", help="Render upstream reasoning-graph HTML viewer (supports layered extends)")
    p_render.add_argument("--yaml", type=Path, required=True)
    p_render.add_argument("--out", type=Path, required=True)
    p_render.add_argument("--skill-root", type=Path, default=DEFAULT_SKILL_ROOT)

    p_wb = sub.add_parser("workbench", help="Render zero-YAML Visual Knowledge & Human Review Workbench HTML")
    p_wb.add_argument("--yaml", type=Path, required=True)
    p_wb.add_argument("--patch", type=Path, default=None)
    p_wb.add_argument("--db", type=Path, default=None)
    p_wb.add_argument("--out", type=Path, required=True)

    p_srv = sub.add_parser("serve", help="Launch local interactive HTTP Human Review Workbench")
    p_srv.add_argument("--yaml", type=Path, required=True)
    p_srv.add_argument("--patch", type=Path, default=None)
    p_srv.add_argument("--db", type=Path, default=None)
    p_srv.add_argument("--routes", type=Path, default=None)
    p_srv.add_argument("--repo", type=Path, default=None)
    p_srv.add_argument("--repo-id", type=str, default=None)
    p_srv.add_argument("--host", type=str, default="127.0.0.1")
    p_srv.add_argument("--port", type=int, default=8765)

    p_stats = sub.add_parser("stats", help="Show graph node/edge/domain/layer statistics from YAML or SQLite")
    p_stats.add_argument("--yaml", type=Path, required=True, help="YAML or .sqlite3 path")

    p_conv = sub.add_parser("convert-events", help="Convert SARIF v2.1.0 or TheHive outputs into canonical AuditFeedbackEvent JSONL")
    p_conv.add_argument("--in", dest="input_path", type=Path, required=True, help="SARIF (.sarif) or TheHive JSON path")
    p_conv.add_argument("--runs-dir", type=Path, default=None)
    p_conv.add_argument("--format", type=str, default="auto", choices=["auto", "sarif", "thehive", "events"])
    p_conv.add_argument("--out", type=Path, required=True, help="Output AuditFeedbackEvent .jsonl path")

    p_distill = sub.add_parser("distill", help="Distill TheHive, SARIF v2.1.0, or AuditFeedbackEvent outputs into Staging Patch & SQLite")
    p_distill.add_argument("--run-json", type=Path, required=True, help="TheHive JSON, SARIF v2.1.0 (.sarif), or events.jsonl")
    p_distill.add_argument("--format", type=str, default="auto", choices=["auto", "sarif", "thehive", "events"])
    p_distill.add_argument("--yaml", type=Path, default=None, help="Current graph YAML for gap matching")
    p_distill.add_argument("--runs-dir", type=Path, default=None)
    p_distill.add_argument("--db", type=Path, default=None, help="Optional rgraph.sqlite3 to deduplicate into staging_candidates")
    p_distill.add_argument("--repo-id", type=str, default=None)
    p_distill.add_argument("--ttl-days", type=float, default=30.0)
    p_distill.add_argument("--out", type=Path, required=True)

    p_apply = sub.add_parser("apply-review", help="Apply human review decisions JSON to layered YAMLs + recompile SQLite")
    p_apply.add_argument("--yaml", type=Path, required=True)
    p_apply.add_argument("--patch", type=Path, default=None)
    p_apply.add_argument("--decisions", type=Path, required=True, help="Path to review_decisions.json")
    p_apply.add_argument("--db", type=Path, default=None)
    p_apply.add_argument("--routes", type=Path, default=None)
    p_apply.add_argument("--repo", type=Path, default=None)
    p_apply.add_argument("--repo-id", type=str, default=None)
    p_apply.add_argument("--reviewer", type=str, default="human")

    args = ap.parse_args(argv)

    if args.cmd == "init":
        res = init_repository_scaffold(
            repo_root=args.repo,
            out_dir=args.out_dir,
            extends=args.extends,
            repo_id=args.repo_id,
            plugin_id=args.plugin,
            probe_yaml=args.probe_yaml,
            seed_max_mechanisms=args.seed_max_mechanisms,
            seed_max_gaps=args.seed_max_gaps,
            empty=args.empty,
            overwrite=args.overwrite,
            mine=args.mine,
            mine_mode=args.mine_mode,
            mine_concurrency=args.concurrency,
            mine_max_subsystems=args.max_subsystems,
            base_url=args.base_url,
            model=args.model,
            env_file=args.env_file,
            skill_root=args.skill_root,
        )
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "probes":
        if args.detect_repo:
            rankings = DEFAULT_SCANNER_REGISTRY.detect_rankings(args.detect_repo)
            print(json.dumps({"repo": str(args.detect_repo.resolve()), "rankings": rankings}, ensure_ascii=False, indent=2))
        else:
            print(json.dumps({"plugins": DEFAULT_SCANNER_REGISTRY.list_plugins()}, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "scan":
        scan_rep = DEFAULT_SCANNER_REGISTRY.scan_repository(
            args.repo,
            plugin_id=args.plugin,
            probe_yaml=args.probe_yaml,
        )
        report = scan_rep.to_dict()
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        print(json.dumps({
            "matched_plugin": scan_rep.plugin_id,
            "recommended_extends": scan_rep.recommended_extends,
            "subsystems": len(scan_rep.subsystems),
            "mechanisms": len(scan_rep.mechanisms),
            "gap_seeds": len(scan_rep.gap_seeds),
            **scan_rep.stats,
        }, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "flatten":
        merged, _ = load_layered_graph(args.yaml, strip_layer_meta=args.strip_layer_meta)
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(yaml.safe_dump(merged, allow_unicode=True, sort_keys=False), encoding="utf-8")
        print(f"Flattened layered graph ({len(merged['nodes'])} nodes) -> {args.out}")
        return 0

    if args.cmd == "build-db":
        db = SQLiteGraphStore(args.db)
        info = db.compile_from_yaml(args.repo_id, args.yaml, args.routes, repo_root=args.repo)
        if args.repo and args.repo.exists():
            lf = args.lock_file or (args.yaml.resolve().parent / "anchors.lock.json")
            locks = build_anchor_locks(args.yaml, args.repo)
            lf.write_text(json.dumps(locks, ensure_ascii=False, indent=2), encoding="utf-8")
            info["lock_file"] = str(lf)
        print(json.dumps(info, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "check-drift":
        lock_file = args.lock_file or (args.yaml.resolve().parent / "anchors.lock.json")
        if args.lock:
            locks = build_anchor_locks(args.yaml, args.repo)
            lock_file.parent.mkdir(parents=True, exist_ok=True)
            lock_file.write_text(json.dumps(locks, ensure_ascii=False, indent=2), encoding="utf-8")
            db_count = 0
            if args.db and args.db.exists():
                db_count = SQLiteGraphStore(args.db).save_anchor_locks(args.repo_id, locks)
            print(json.dumps({
                "action": "locked",
                "lock_file": str(lock_file),
                "locked_node_count": locks["locked_node_count"],
                "locked_anchor_count": locks["locked_anchor_count"],
                "unresolved_on_lock": locks["unresolved_on_lock"],
                "sqlite_anchors_saved": db_count,
            }, ensure_ascii=False, indent=2))
            return 0

        res = check_anchor_drift(
            args.yaml,
            args.repo,
            lock_file_path=lock_file if lock_file.exists() else None,
            sqlite_db_path=args.db,
            repo_id=args.repo_id,
            relocate_yaml=args.relocate_yaml,
            downgrade_yaml=args.downgrade_yaml,
            skill_root=args.skill_root,
        )
        print(json.dumps(res, ensure_ascii=False, indent=2))
        if args.fail_on_drift and res["summary"]["stale"] > 0:
            return 2
        return 0

    if args.cmd == "gc":
        db = SQLiteGraphStore(args.db)
        res = db.gc_staging(
            args.repo_id,
            ttl_days=args.ttl_days,
            max_age_seconds=args.max_age_seconds,
            repo_root=args.repo,
            purge_terminal_days=args.purge_days,
            purge_all_terminal=args.purge_terminal,
            patches_dir=args.patches_dir,
            delete_archived_patches=args.delete_archived_patches,
        )
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "validate":
        merged, chain = load_layered_graph(args.yaml, strip_layer_meta=True)
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as tf:
            yaml.safe_dump(merged, tf, allow_unicode=True, sort_keys=False)
            tmp_path = Path(tf.name)
        try:
            errs = validate_yaml(tmp_path, skill_root=args.skill_root)
            if errs:
                print(f"FAIL: {len(errs)} validation error(s):", file=sys.stderr)
                for e in errs:
                    print(f"  - {e}", file=sys.stderr)
                return 1
            print(f"rg_validate: PASS (0 structural errors across {len(chain)} layer(s), {len(merged['nodes'])} nodes)")
            audit_args = ["--yaml", str(tmp_path)]
            if args.strict_audit:
                audit_args.append("--strict")
            proc = run_skill_script("rg_audit.py", audit_args, skill_root=args.skill_root)
            sys.stdout.write(proc.stdout)
            sys.stderr.write(proc.stderr)
            return proc.returncode
        finally:
            tmp_path.unlink(missing_ok=True)

    if args.cmd == "slice":
        gpath = args.db or args.yaml
        if not gpath:
            print("Provide --yaml or --db", file=sys.stderr)
            return 2
        store = open_graph_store(gpath, args.routes, repo_id="target")
        if args.domain and not args.query and not args.symbol and not args.file:
            sys.stdout.write(store.export_topological_slice("target", domains=args.domain, max_nodes=args.max_nodes))
        else:
            ranked = store.retrieve_ranked_slice(
                "target",
                stage=args.stage,
                query=args.query,
                file_paths=args.file,
                symbols=args.symbol,
                attack_class=args.attack_class,
                source_root=args.repo,
                max_nodes=args.max_nodes,
                max_chars=args.max_chars,
            )
            sys.stdout.write(ranked["markdown"])
        return 0

    if args.cmd == "export-tasks":
        store = open_graph_store(args.yaml, args.routes, repo_id="target")
        tasks = export_hunt_tasks(store, "target", repo_root=args.repo_root)
        write_hunt_tasks_jsonl(tasks, args.out)
        print(f"Exported {len(tasks)} logic HuntTask(s) -> {args.out}")
        return 0

    if args.cmd == "render":
        merged, _ = load_layered_graph(args.yaml, strip_layer_meta=True)
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as tf:
            yaml.safe_dump(merged, tf, allow_unicode=True, sort_keys=False)
            tmp_path = Path(tf.name)
        try:
            out = render_html(tmp_path, args.out, skill_root=args.skill_root)
            print(f"Rendered HTML viewer -> {out}")
            return 0
        finally:
            tmp_path.unlink(missing_ok=True)

    if args.cmd == "workbench":
        out = render_workbench_html(
            args.yaml,
            args.out,
            patch_yaml_path=args.patch,
            sqlite_db_path=args.db,
        )
        print(f"Rendered Visual Workbench -> {out}")
        return 0

    if args.cmd == "serve":
        serve_workbench(
            graph_yaml_path=args.yaml,
            patch_yaml_path=args.patch,
            sqlite_db_path=args.db,
            routes_path=args.routes,
            repo_root=args.repo,
            repo_id=args.repo_id,
            host=args.host,
            port=args.port,
        )
        return 0

    if args.cmd == "convert-events":
        detected, events = load_audit_events(args.input_path, runs_dir=args.runs_dir, fmt=args.format)
        cnt = write_events_jsonl(events, args.out)
        print(json.dumps({
            "detected_format": detected,
            "events_exported": cnt,
            "output_jsonl": str(args.out),
        }, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "mine":
        res = mine_l2_invariants(
            repo_root=args.repo,
            l2_yaml_path=args.yaml,
            routes_path=args.routes,
            sqlite_db_path=args.db,
            mode=args.mode,
            concurrency=args.concurrency,
            max_subsystems=args.max_subsystems,
            plugin_id=args.plugin,
            probe_yaml=args.probe_yaml,
            api_key=args.api_key,
            base_url=args.base_url,
            model=args.model,
            env_file=args.env_file,
            skill_root=args.skill_root,
        )
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "sync-board":
        meta = sync_kanban_snapshot(
            l2_yaml_path=args.yaml,
            sqlite_db_path=args.db,
            patch_yaml_path=args.patch,
            phase_label=args.phase,
        )
        print(json.dumps(meta, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "distill":
        summary = distill_ab_results(
            args.run_json,
            args.out,
            graph_yaml_path=args.yaml,
            runs_dir=args.runs_dir,
            sqlite_db_path=args.db,
            repo_id=args.repo_id,
            ttl_days=args.ttl_days,
            input_format=args.format,
        )
        if args.yaml and Path(args.yaml).exists():
            board_meta = sync_kanban_snapshot(
                l2_yaml_path=args.yaml,
                sqlite_db_path=args.db,
                patch_yaml_path=args.out,
                phase_label="挖后审计回流待签批 (Post-Audit Distilled)",
            )
            summary["kanban_synced"] = board_meta["workbench_html"]
        print(json.dumps(summary, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "apply-review":
        raw_dec = json.loads(args.decisions.read_text(encoding="utf-8"))
        dec_list = raw_dec.get("decisions") if isinstance(raw_dec, dict) else raw_dec
        res = apply_review_decisions(
            root_yaml_path=args.yaml,
            patch_yaml_path=args.patch,
            decisions=dec_list or [],
            sqlite_db_path=args.db,
            routes_path=args.routes,
            repo_root=args.repo,
            repo_id=args.repo_id,
            reviewer=args.reviewer,
        )
        print(json.dumps(res, ensure_ascii=False, indent=2))
        return 0

    if args.cmd == "stats":
        store = open_graph_store(args.yaml, repo_id="target")
        print(json.dumps(store.stats("target"), ensure_ascii=False, indent=2))
        return 0

    return 1


if __name__ == "__main__":
    raise SystemExit(main())
