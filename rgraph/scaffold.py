"""One-command repository onboarding scaffold (`rgraph init`).

Bootstraps a brand-new target repository in <5 seconds:
  1. Auto-detects repository language/framework via `DEFAULT_SCANNER_REGISTRY` (or runs `--probe-yaml`).
  2. Resolves or bootstraps `--extends` base layers (`ohos-sa` -> L0+L1, `core` -> L0, `none`, or path).
  3. Generates `domain_routes.json` from discovered subsystems/entrypoints.
  4. Generates a strict-validation-clean `L2` graph `rg-repo-<slug>.yaml` seeded with verified
     mechanisms/guards and `unverified` proof-obligation chains (`F-GAP-* -> J-GAP-*`).
  5. Locks C++/Java/Go/custom code snippet hashes (`anchors.lock.json`), compiles `rgraph.sqlite3`,
     exports `hunt_tasks.jsonl`, and renders the zero-YAML Miro Whiteboard (`rgraph-workbench.html`).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import tempfile
import time
from pathlib import Path
from typing import Any

import yaml

from .drift import build_anchor_locks
from .scanner import DEFAULT_SCANNER_REGISTRY
from .scanner.base import sanitize_rg_text
from .skill_bridge import DEFAULT_SKILL_ROOT, validate_yaml
from .sqlite_store import SQLiteGraphStore
from .store import load_layered_graph, open_graph_store
from .tasks import export_hunt_tasks, write_hunt_tasks_jsonl
from .workbench import render_workbench_html


def derive_repo_slug(repo_root: Path, explicit_repo_id: str | None = None) -> str:
    if explicit_repo_id and explicit_repo_id.strip():
        return re.sub(r"[^a-zA-Z0-9_-]+", "-", explicit_repo_id.strip().lower()).strip("-")
    name = repo_root.name
    for pfx in ("targetRepo_", "target_repo_", "repo_"):
        if name.startswith(pfx):
            name = name[len(pfx) :]
    for sfx in ("-master", "_master", "-main", "_main", "-dev", "_dev"):
        if name.endswith(sfx) and len(name) > len(sfx) + 2:
            name = name[: -len(sfx)]
    slug = re.sub(r"[^a-zA-Z0-9]+", "-", name.lower()).strip("-")
    return slug or "target-repo"


def _find_template_common_dir(out_dir: Path) -> Path | None:
    pkg_dir = Path(__file__).resolve().parent
    pkg_root = pkg_dir.parent
    candidates = [
        out_dir.parent / "common",
        pkg_root / "graphs" / "common",
        pkg_dir / "_bundled" / "common",
        pkg_root / "common",
    ]
    for c in candidates:
        if (c / "rg-core-security.yaml").exists():
            return c.resolve()
    return None


def _resolve_extends_list(
    extends_arg: str,
    recommended_extends: str,
    out_dir: Path,
) -> tuple[list[str], bool, bool]:
    """Return `(extends_rel_list, has_core_authz_axiom, is_ohos_sa)`."""
    eff = (recommended_extends if extends_arg == "auto" else extends_arg).strip()
    if eff.lower() in ("none", "false", ""):
        return [], False, False

    if eff.lower() in ("ohos-sa", "ohos", "l1-ohos-sa", "core", "l0", "l0-core"):
        is_ohos = eff.lower() in ("ohos-sa", "ohos", "l1-ohos-sa")
        target_fname = "rg-platform-ohos-sa.yaml" if is_ohos else "rg-core-security.yaml"
        local_common = out_dir.parent / "common"
        tmpl_common = _find_template_common_dir(out_dir)

        if not (local_common / target_fname).exists():
            if tmpl_common is None:
                raise FileNotFoundError(
                    f"Cannot locate base layer template '{target_fname}' for --extends {eff}"
                )
            local_common.mkdir(parents=True, exist_ok=True)
            shutil.copy2(tmpl_common / "rg-core-security.yaml", local_common / "rg-core-security.yaml")
            if is_ohos and (tmpl_common / "rg-platform-ohos-sa.yaml").exists():
                shutil.copy2(tmpl_common / "rg-platform-ohos-sa.yaml", local_common / "rg-platform-ohos-sa.yaml")

        rel = os.path.relpath(local_common / target_fname, out_dir).replace("\\", "/")
        if not rel.startswith("."):
            rel = "./" + rel
        return [rel], True, is_ohos

    # Explicit custom YAML file path
    ext_path = Path(eff).resolve()
    if not ext_path.exists():
        raise FileNotFoundError(f"Base graph specified in --extends not found: {eff}")
    try:
        rel = os.path.relpath(ext_path, out_dir).replace("\\", "/")
    except ValueError:
        rel = ext_path.as_posix()
    merged_base, _ = load_layered_graph(ext_path)
    base_ids = {str(n.get("id")) for n in (merged_base.get("nodes") or [])}
    return [rel], ("F-CORE-AUTHZ-01" in base_ids), ("F-PLAT-BINDER-01" in base_ids)


def _build_domain_routes_config(
    default_domain: str,
    subsystems: list[dict[str, Any]],
    is_ohos_sa: bool,
) -> dict[str, Any]:
    default_doms = [default_domain]
    if is_ohos_sa and "state-thread-ctx" not in default_doms:
        default_doms.append("state-thread-ctx")

    attack_map: dict[str, list[str]] = {
        "auth_bypass": [default_domain],
        "privilege_escalation": [default_domain, "state-thread-ctx"] if is_ohos_sa else [default_domain],
        "business_logic": [default_domain],
        "info_leak": [default_domain],
        "dos": [default_domain],
    }
    if is_ohos_sa:
        attack_map["race_condition"] = ["state-thread-ctx", "lifecycle-core"]
        attack_map["uaf"] = ["lifecycle-core", "state-thread-ctx"]
        attack_map["null_deref"] = ["state-thread-ctx", "lifecycle-core"]

    routes = [
        {
            "domains": [sub["domain"]],
            "path_globs": sub.get("path_globs") or [f"*{sub['domain']}*"],
            "symbols": sub.get("symbols") or [],
        }
        for sub in subsystems
        if sub.get("domain") and sub["domain"] != default_domain
    ]

    return {
        "default_domains": default_doms,
        "fallback_domains": [default_domain],
        "attack_class_domains": attack_map,
        "routes": routes,
    }


def init_repository_scaffold(
    *,
    repo_root: str | Path,
    out_dir: str | Path | None = None,
    extends: str = "auto",
    repo_id: str | None = None,
    plugin_id: str = "auto",
    probe_yaml: str | Path | None = None,
    seed_max_mechanisms: int = 6,
    seed_max_gaps: int = 6,
    empty: bool = False,
    overwrite: bool = False,
    mine: bool = False,
    mine_mode: str = "auto",
    mine_concurrency: int = 8,
    mine_max_subsystems: int = 6,
    api_key: str | None = None,
    base_url: str | None = None,
    model: str | None = None,
    env_file: str | Path | None = None,
    llm_caller: Any = None,
    skill_root: Path = DEFAULT_SKILL_ROOT,
) -> dict[str, Any]:
    """One-command repository onboarding scaffold (`rgraph init`)."""
    t0 = time.perf_counter()
    root = Path(repo_root).resolve()
    if not root.exists():
        raise FileNotFoundError(f"Target repository root does not exist: {root}")

    slug = derive_repo_slug(root, repo_id)
    target_dir = Path(out_dir).resolve() if out_dir else (Path.cwd() / slug).resolve()
    l2_yaml_path = target_dir / f"rg-repo-{slug}.yaml"
    if l2_yaml_path.exists() and not overwrite:
        raise FileExistsError(
            f"Scaffold L2 graph already exists at {l2_yaml_path}. Pass --overwrite to regenerate."
        )

    target_dir.mkdir(parents=True, exist_ok=True)

    # 1. Auto-detect / run ScannerPlugin
    scan_rep = DEFAULT_SCANNER_REGISTRY.scan_repository(
        root,
        plugin_id=plugin_id,
        probe_yaml=probe_yaml,
    )
    scan_dict = scan_rep.to_dict()
    scan_json_path = target_dir / "scan_report.json"
    scan_json_path.write_text(json.dumps(scan_dict, ensure_ascii=False, indent=2), encoding="utf-8")

    # 2. Resolve `--extends` inheritance chain
    extends_list, has_core_axiom, is_ohos_sa = _resolve_extends_list(
        extends,
        scan_rep.recommended_extends,
        target_dir,
    )

    # 3. Synthesize `domain_routes.json`
    routes_cfg = _build_domain_routes_config(
        scan_rep.default_domain,
        scan_rep.subsystems,
        is_ohos_sa,
    )
    routes_path = target_dir / "domain_routes.json"
    routes_path.write_text(json.dumps(routes_cfg, ensure_ascii=False, indent=2), encoding="utf-8")

    # 4. Synthesize initial L2 YAML (`rg-repo-<slug>.yaml`)
    today = time.strftime("%Y-%m-%d")
    sub_names = [s["domain"] for s in scan_rep.subsystems[:8]]
    nodes: list[dict[str, Any]] = []

    # Baseline scan inventory node (always present so `--empty` still forms a valid graph)
    init_fact_id = "F-INIT-SCAN-01"
    nodes.append({
        "id": init_fact_id,
        "domain": scan_rep.default_domain,
        "kind": "fact",
        "provenance": "cross-module-scan",
        "title": sanitize_rg_text(f"{slug} 仓库静态机制探针基线扫描与业务域自动划分"),
        "statement": sanitize_rg_text(
            f"静态探针已完成 {slug} 仓库源码入口、鉴权机制与业务子域聚类扫描，共划分 {max(1, len(sub_names))} 个子域。"
        ),
        "deps": [],
        "status": "verified",
        "basis": "computation",
        "evidence": f"{target_dir.name}/scan_report.json",
    })

    seeded_mech_count = 0
    seeded_gap_count = 0
    if not empty:
        m_idx = 1
        g_idx = 1
        for mech in scan_rep.mechanisms[: max(0, seed_max_mechanisms)]:
            is_guard = mech.get("role") == "benign_guard"
            nid = f"F-GUARD-{g_idx:02d}" if is_guard else f"F-MECH-{m_idx:02d}"
            if is_guard:
                g_idx += 1
            else:
                m_idx += 1
            node_obj: dict[str, Any] = {
                "id": nid,
                "domain": mech.get("domain") or scan_rep.default_domain,
                "kind": "fact",
                "provenance": mech.get("provenance") or "code-mechanism",
                "title": sanitize_rg_text(str(mech["title"])),
                "statement": sanitize_rg_text(str(mech["statement"])),
                "deps": [],
                "status": "verified",
                "basis": "stated",
                "evidence": str(mech["evidence"]),
            }
            if is_guard:
                node_obj["role"] = "benign_guard"
            nodes.append(node_obj)
            seeded_mech_count += 1

        for idx, gap in enumerate(scan_rep.gap_seeds[: max(0, seed_max_gaps)], start=1):
            fid = f"F-GAP-{idx:02d}"
            jid = f"J-GAP-{idx:02d}"
            dom = gap.get("domain") or scan_rep.default_domain
            nodes.append({
                "id": fid,
                "domain": dom,
                "kind": "fact",
                "provenance": "code-gap",
                "title": sanitize_rg_text(str(gap["title"])),
                "statement": sanitize_rg_text(str(gap["statement"])),
                "deps": [],
                "status": "unverified",
                "evidence": str(gap["evidence"]),
            })
            base_dep = "F-CORE-AUTHZ-01" if has_core_axiom else init_fact_id
            nodes.append({
                "id": jid,
                "domain": dom,
                "kind": "inference",
                "derivation": "deductive",
                "title": sanitize_rg_text(f"待核销风险推论：{gap['title']}"),
                "statement": sanitize_rg_text(
                    f"若上述入口及下游调用链确无前置身份或资源归属拦截，非特权调用方可沿该路径触发越权或状态破坏。"
                ),
                "deps": [base_dep, fid],
                "status": "conditional",
                "evidence": str(gap["evidence"]),
            })
            seeded_gap_count += 1

    l2_doc: dict[str, Any] = {
        "review": {"last_reviewed": today},
        "layer": "L2",
        "inheritable": False,
    }
    if extends_list:
        l2_doc["extends"] = extends_list
    l2_doc.update({
        "version": 1,
        "title": f"{slug} · 领域推理图谱 (L2 仓库专属层)",
        "scope": {
            "decided": today,
            "question": f"{slug} 仓库在外部入口鉴权、跨租户资源归属核验与状态生命周期上存在哪些业务不变量守卫与待核销逻辑缺口？",
            "in": [
                f"由探针 {scan_rep.plugin_id} 自动识别的业务子域（{', '.join(sub_names) if sub_names else scan_rep.default_domain}）",
                "对外服务接口的调用方身份鉴权、句柄归属与关键业务状态转换约束",
            ],
            "out": [
                "单元测试桩代码与构建产物目录",
                "其他独立业务仓库的 L2 专属实现规则",
            ],
        },
        "config": {
            "required_fields": ["domain", "evidence"],
            "id_prefix_by_kind": {"fact": "F", "inference": "J", "decision": "D", "question": "Q"},
            "fact_provenance_values": [
                "code-mechanism",
                "ipc-table",
                "container-contract",
                "cross-module-scan",
                "code-gap",
            ],
            "inference_derivation_values": ["deductive", "defeasible"],
            "decision_by_values": ["human", "agent"],
        },
        "nodes": nodes,
        "changelog": [
            {
                "date": today,
                "change": (
                    f"通过 rgraph init ({scan_rep.plugin_id}) 一键开荒生成初始 L2 图谱："
                    f"自动聚类 {len(scan_rep.subsystems)} 个子域，注入 {seeded_mech_count} 个机制/守卫种子与 {seeded_gap_count} 条待核销缺口推论链。"
                ),
            }
        ],
    })
    l2_yaml_path.write_text(yaml.safe_dump(l2_doc, allow_unicode=True, sort_keys=False), encoding="utf-8")

    # 5. Validate with `rg_validate` if skill_root is available
    validation_passed = None
    if (Path(skill_root) / "scripts" / "rg_validate.py").exists():
        merged_flat, _ = load_layered_graph(l2_yaml_path, strip_layer_meta=True)
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as tf:
            yaml.safe_dump(merged_flat, tf, allow_unicode=True, sort_keys=False)
            tmp_check = Path(tf.name)
        try:
            errs = validate_yaml(tmp_check, skill_root=skill_root)
        finally:
            tmp_check.unlink(missing_ok=True)
        if errs:
            raise ValueError(f"rgraph init generated graph failed rg_validate: {errs}")
        validation_passed = True

    # 6. Lock snippet anchors + compile `rgraph.sqlite3`
    locks = build_anchor_locks(l2_yaml_path, root)
    lock_path = target_dir / "anchors.lock.json"
    lock_path.write_text(json.dumps(locks, ensure_ascii=False, indent=2), encoding="utf-8")

    db_path = target_dir / "rgraph.sqlite3"
    db = SQLiteGraphStore(db_path)
    compile_info = db.compile_from_yaml(slug, l2_yaml_path, routes_path)
    db.save_anchor_locks(slug, locks)

    # 7. Render Miro + TIDE Visual Whiteboard (`rgraph-workbench.html`) & export initial `hunt_tasks.jsonl`
    wb_path = target_dir / "rgraph-workbench.html"
    render_workbench_html(l2_yaml_path, wb_path, sqlite_db_path=db_path)

    tasks_path = target_dir / "hunt_tasks.jsonl"
    exported_tasks = 0
    if seeded_gap_count > 0:
        store = open_graph_store(db_path, routes_path, repo_id=slug)
        tasks = export_hunt_tasks(store, slug, repo_root=root)
        write_hunt_tasks_jsonl(tasks, tasks_path)
        exported_tasks = len(tasks)

    mine_summary: dict[str, Any] | None = None
    if mine:
        from .miner import mine_l2_invariants

        mine_summary = mine_l2_invariants(
            repo_root=root,
            l2_yaml_path=l2_yaml_path,
            routes_path=routes_path,
            sqlite_db_path=db_path,
            mode=mine_mode,
            concurrency=mine_concurrency,
            max_subsystems=mine_max_subsystems,
            plugin_id=plugin_id,
            probe_yaml=probe_yaml,
            api_key=api_key,
            base_url=base_url,
            model=model,
            env_file=env_file,
            llm_caller=llm_caller,
            skill_root=skill_root,
        )
        if mine_mode == "auto":
            compile_info["compiled_nodes"] = mine_summary["compiled_nodes"]
            locks["locked_anchor_count"] = mine_summary["locked_anchors"]
            exported_tasks = mine_summary["exported_hunt_tasks"]
    else:
        from .miner import sync_kanban_snapshot

        sync_kanban_snapshot(
            l2_yaml_path=l2_yaml_path,
            sqlite_db_path=db_path,
            phase_label="初始静态脚手架已同步 (Init Scaffold)",
        )

    elapsed_ms = round((time.perf_counter() - t0) * 1000.0, 1)
    return {
        "mine_summary": mine_summary,
        "repo_id": slug,
        "repo_root": str(root),
        "out_dir": str(target_dir),
        "matched_plugin": scan_rep.plugin_id,
        "plugin_title": scan_rep.plugin_title,
        "extends": extends_list,
        "subsystems_count": len(scan_rep.subsystems),
        "domains": [s["domain"] for s in scan_rep.subsystems],
        "compiled_nodes": compile_info["compiled_nodes"],
        "compiled_edges": compile_info["compiled_edges"],
        "seeded_mechanisms": seeded_mech_count,
        "seeded_gap_chains": seeded_gap_count,
        "locked_anchors": locks["locked_anchor_count"],
        "exported_hunt_tasks": exported_tasks,
        "rg_validate_passed": validation_passed,
        "elapsed_ms": elapsed_ms,
        "artifacts": {
            "l2_yaml": str(l2_yaml_path),
            "domain_routes": str(routes_path),
            "sqlite_db": str(db_path),
            "anchors_lock": str(lock_path),
            "workbench_html": str(wb_path),
            "scan_report": str(scan_json_path),
            "hunt_tasks": str(tasks_path) if exported_tasks > 0 else None,
        },
    }
