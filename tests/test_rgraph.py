"""Unit and integration tests for rgraph (L0/L1/L2 inheritance, SQLiteGraphStore, HITL review, Workbench)."""

from __future__ import annotations

import json
import shutil
from pathlib import Path

import jsonschema
import pytest

from rgraph import (
    AuditFeedbackEvent,
    DEFAULT_SCANNER_REGISTRY,
    DomainRouter,
    GraphStore,
    SQLiteGraphStore,
    YAMLGraphStore,
    apply_review_decisions,
    build_anchor_locks,
    check_anchor_drift,
    compute_candidate_fingerprint,
    distill_ab_results,
    export_hunt_tasks,
    init_repository_scaffold,
    load_audit_events,
    load_layered_graph,
    open_graph_store,
    render_workbench_html,
    resolve_skill_root,
)
from rgraph.scanner import OhosCppScanner
from rgraph.skill_bridge import render_html, run_skill_script, validate_yaml

ROOT = Path(__file__).resolve().parent.parent
WORKSPACE_ROOT = (ROOT.parent / "workspace") if (ROOT.parent / "workspace").is_dir() else (ROOT / "workspace")
BT_REPO = WORKSPACE_ROOT / "targetRepo_communication_bluetooth-master"
RG_ROOT = (ROOT / "graphs") if (ROOT / "graphs").is_dir() else (WORKSPACE_ROOT / "rgraph")
COMMON_DIR = RG_ROOT / "common"
L0_YAML = COMMON_DIR / "rg-core-security.yaml"
L1_YAML = COMMON_DIR / "rg-platform-ohos-sa.yaml"
BT_RG_DIR = RG_ROOT / "ohos_bluetooth"
BT_LAYERED_YAML = BT_RG_DIR / "rg-repo-ohos-bluetooth.yaml"
BT_ROUTES = BT_RG_DIR / "domain_routes.json"
HUNT_TASK_SCHEMA = WORKSPACE_ROOT / "TheHive-main/schemas/hunt_task.schema.json"
AB02_JSON = Path(__file__).resolve().parent / "fixtures/ab02_events.jsonl"


def test_graph_store_protocol_and_stats():
    store = YAMLGraphStore()
    assert isinstance(store, GraphStore)
    store.register("ohos-bluetooth", BT_LAYERED_YAML, BT_ROUTES)
    st = store.stats("ohos-bluetooth")
    assert st["total_nodes"] >= 75
    assert st["by_layer"]["L0"] == 4
    assert st["by_layer"]["L1"] >= 7
    assert st["by_layer"]["L2"] >= 65
    assert st["total_dep_edges"] >= 75


def test_three_layer_inheritance_and_cross_repo_isolation(tmp_path: Path):
    # 1. Merged L0 -> L1 -> L2 passes strict rg_validate + rg_audit with 0 errors & 0 warnings
    merged, chain = load_layered_graph(BT_LAYERED_YAML, strip_layer_meta=True)
    assert [c["layer"] for c in chain] == ["L0", "L1", "L2"]
    flat_path = tmp_path / "flattened.yaml"
    import yaml
    flat_path.write_text(yaml.safe_dump(merged, allow_unicode=True, sort_keys=False), encoding="utf-8")
    errs = validate_yaml(flat_path)
    assert errs == [], f"rg_validate errors on layered graph: {errs}"
    proc = run_skill_script("rg_audit.py", ["--yaml", str(flat_path), "--strict"])
    assert proc.returncode == 0, f"rg_audit strict failed: {proc.stdout}\n{proc.stderr}"

    # 2. Loading L1 standalone (for migrating to e.g. Wi-Fi or Telephony repo) carries L0+L1 ONLY, zero L2 Bluetooth leakage!
    l1_merged, l1_chain = load_layered_graph(L1_YAML)
    assert [c["layer"] for c in l1_chain] == ["L0", "L1"]
    l1_ids = {n["id"] for n in l1_merged["nodes"]}
    assert "F-CORE-AUTHZ-01" in l1_ids
    assert "J-CTX-01" in l1_ids
    assert "F-PLAT-BINDER-01" in l1_ids
    assert not any(nid.startswith(("F-GATTS-", "F-ADV-", "F-SOCK-", "F-HFPHF-")) for nid in l1_ids)


def test_sqlite_graph_store_parity_with_yaml(tmp_path: Path):
    db_path = tmp_path / "rgraph.sqlite3"
    sql_store = SQLiteGraphStore(db_path)
    assert isinstance(sql_store, GraphStore)
    info = sql_store.compile_from_yaml("ohos-bluetooth", BT_LAYERED_YAML, BT_ROUTES)
    assert info["compiled_nodes"] >= 75

    yaml_store = YAMLGraphStore()
    yaml_store.register("ohos-bluetooth", BT_LAYERED_YAML, BT_ROUTES)

    files = ["services/bluetooth/server/src/bluetooth_socket_server.cpp"]
    d_sql = sql_store.resolve_domains("ohos-bluetooth", files, attack_class="auth_bypass")
    d_yml = yaml_store.resolve_domains("ohos-bluetooth", files, attack_class="auth_bypass")
    assert d_sql == d_yml

    md_sql = sql_store.export_topological_slice("ohos-bluetooth", domains=d_sql)
    md_yml = yaml_store.export_topological_slice("ohos-bluetooth", domains=d_yml)
    # Every ### NODE_ID header must match in identical topological order!
    import re
    ids_sql = re.findall(r"^###\s+([A-Za-z0-9_-]+)\s+—", md_sql, flags=re.M)
    ids_yml = re.findall(r"^###\s+([A-Za-z0-9_-]+)\s+—", md_yml, flags=re.M)
    assert ids_sql == ids_yml
    assert "F-CORE-AUTHZ-01" in ids_sql
    assert "J-SOCK-02" in ids_sql

    imp_sql = sql_store.get_impacted_downstream("ohos-bluetooth", "F-CORE-AUTHZ-01")
    imp_yml = yaml_store.get_impacted_downstream("ohos-bluetooth", "F-CORE-AUTHZ-01")
    assert imp_sql == imp_yml
    assert "J-AUTHZ-01" in imp_sql
    assert "J-GATTS-01" in imp_sql

    # open_graph_store auto-detects .sqlite3 vs .yaml
    auto_store = open_graph_store(db_path)
    assert isinstance(auto_store, SQLiteGraphStore)
    assert auto_store.get_node("target", "F-PLAT-BINDER-01") is not None


def test_distill_fan_in_questions_and_hitl_review_workflow(tmp_path: Path):
    if not AB02_JSON.exists():
        pytest.skip("rgraph-ab-02 results not present")

    # Copy layered graph tree into tmp_path to test transactional human sign-off safely
    tmp_common = tmp_path / "common"
    tmp_bt = tmp_path / "ohos_bluetooth"
    shutil.copytree(COMMON_DIR, tmp_common)
    tmp_bt.mkdir()
    shutil.copy2(BT_LAYERED_YAML, tmp_bt / "rg-repo-ohos-bluetooth.yaml")
    shutil.copy2(BT_ROUTES, tmp_bt / "domain_routes.json")
    tmp_l2 = tmp_bt / "rg-repo-ohos-bluetooth.yaml"
    tmp_patch = tmp_bt / "patch-ab02.yaml"
    tmp_db = tmp_bt / "rgraph.sqlite3"

    summary = distill_ab_results(AB02_JSON, tmp_patch, graph_yaml_path=tmp_l2)
    assert summary["question_candidates"] >= 2
    assert summary["defect_candidates"] >= 4

    import yaml
    pdata = yaml.safe_load(tmp_patch.read_text(encoding="utf-8"))
    q_ids = {q["suggested_node_id"] for q in pdata["question_candidates"]}
    assert "Q-UP-PROXY-01" in q_ids

    # Pick 1 question to answer, 1 existing gap promotion to approve, and 1 guard to confirm
    q_cand = next(q for q in pdata["question_candidates"] if q["suggested_node_id"] == "Q-UP-PROXY-01")
    promo_cand = next(d for d in pdata["defect_candidates"] if d["candidate_type"] == "promote_existing_gap")
    decisions = [
        {
            "candidate_id": q_cand["candidate_id"],
            "action": "answer_question",
            "target_layer": "L2",
            "answer_statement": "BluetoothHostStub 的 GET_PROFILE 命令在权限表中设为 nullptr，零权限进程可直接获取各子 Profile 的远程代理句柄。",
        },
        {
            "candidate_id": promo_cand["candidate_id"],
            "action": "approve",
        },
    ]
    if pdata["guard_candidates"]:
        g_cand = pdata["guard_candidates"][0]
        decisions.append({
            "candidate_id": g_cand["candidate_id"],
            "action": "reject_as_guard",
            "guard_statement": "经源码核实该入口在 Stub 反序列化层已完成前置非空或令牌校验，不构成越权或崩溃。",
        })

    res = apply_review_decisions(
        root_yaml_path=tmp_l2,
        patch_yaml_path=tmp_patch,
        decisions=decisions,
        sqlite_db_path=tmp_db,
        routes_path=tmp_bt / "domain_routes.json",
        reviewer="security-architect",
    )
    assert res["applied"] == len(decisions)

    db = SQLiteGraphStore(tmp_db)
    assert db.get_node("ohos-bluetooth", "F-AUTHZ-05")["status"] == "verified"
    assert db.get_node("ohos-bluetooth", promo_cand["gap_node_id"])["status"] == "verified"
    logs = db.list_review_logs("ohos-bluetooth")
    assert len(logs) == len(decisions)


def test_exported_hunt_tasks_match_thehive_schema():
    if not BT_REPO.exists() or not HUNT_TASK_SCHEMA.exists():
        pytest.skip("Bluetooth target repo or TheHive schema not present")
    store = open_graph_store(BT_LAYERED_YAML, BT_ROUTES)
    tasks = export_hunt_tasks(store, "target", repo_root=BT_REPO)
    assert len(tasks) >= 8

    schema = json.loads(HUNT_TASK_SCHEMA.read_text(encoding="utf-8"))
    for t in tasks:
        jsonschema.validate(instance=t, schema=schema)
        for rel in t["target_files"]:
            assert (BT_REPO / rel).exists(), f"Missing target_file: {rel}"


def test_zero_dependency_ohos_cpp_scanner():
    if not BT_REPO.exists():
        pytest.skip("Bluetooth target repo not present")
    scanner = OhosCppScanner(BT_REPO)
    stubs = scanner.scan_stubs()
    assert stubs["total_stubs"] == 21
    assert len(stubs["zero_permission_ipc_entries"]) == 47


def test_render_workbench_html(tmp_path: Path):
    out_html = tmp_path / "rgraph-workbench.html"
    built = render_workbench_html(BT_LAYERED_YAML, out_html)
    assert built.exists()
    content = built.read_text(encoding="utf-8")
    assert "人工签批工作台" in content
    assert "三层跨仓继承看板" in content
    assert "F-CORE-AUTHZ-01" in content
    assert "F-PLAT-BINDER-01" in content


def test_anchor_drift_shift_relocation_and_stale_blast_radius(tmp_path: Path):
    import yaml

    repo_dir = tmp_path / "repo"
    (repo_dir / "src").mkdir(parents=True)
    cpp_file = repo_dir / "src" / "demo_stub.cpp"
    orig_lines = [
        "// Header line 1",
        "int CheckPerm() { return IsSystemCalling(); }",
        "int HandleFoo(int id) {",
        "    if (!CheckPerm()) return -1;",
        "    return DoFoo(id);",
        "}",
        "int HandleBar(int id) {",
        "    // missing CheckPerm!",
        "    return DoBar(id);",
        "}",
    ]
    cpp_file.write_text("\n".join(orig_lines) + "\n", encoding="utf-8")

    graph_yaml = tmp_path / "rg-demo.yaml"
    graph_doc = {
        "layer": "L2",
        "inheritable": False,
        "version": 1,
        "title": "Demo Drift Graph",
        "config": {
            "required_fields": ["domain", "evidence"],
            "fact_provenance_values": ["code-mechanism"],
            "inference_derivation_values": ["deductive"],
        },
        "nodes": [
            {
                "id": "F-GUARD-FOO",
                "domain": "demo-ipc",
                "kind": "fact",
                "provenance": "code-mechanism",
                "role": "benign_guard",
                "title": "HandleFoo 入口强制调用 CheckPerm 拦截非系统调用",
                "statement": "HandleFoo 在执行前调用 CheckPerm 拦截非系统调用方。",
                "deps": [],
                "status": "verified",
                "basis": "stated",
                "evidence": "src/demo_stub.cpp:3-6",
            },
            {
                "id": "F-BAR-NOP",
                "domain": "demo-ipc",
                "kind": "fact",
                "provenance": "code-mechanism",
                "title": "HandleBar 未执行任何调用方权限核验即执行操作",
                "statement": "HandleBar 直接调用底层 DoBar 且未调用 CheckPerm。",
                "deps": [],
                "status": "verified",
                "basis": "stated",
                "evidence": "src/demo_stub.cpp:7-10",
            },
            {
                "id": "J-BAR-BYPASS",
                "domain": "demo-ipc",
                "kind": "inference",
                "derivation": "deductive",
                "title": "非特权进程可直接调用 HandleBar 越权执行操作",
                "statement": "因 HandleBar 缺失 CheckPerm，任意普通进程均可越权调用。",
                "deps": ["F-BAR-NOP"],
                "status": "verified",
                "basis": "stated",
                "evidence": "src/demo_stub.cpp:7-10",
            },
        ],
        "changelog": [{"date": "2026-12-29", "change": "Init demo graph."}],
    }
    graph_yaml.write_text(yaml.safe_dump(graph_doc, allow_unicode=True, sort_keys=False), encoding="utf-8")

    db_path = tmp_path / "demo.sqlite3"
    db = SQLiteGraphStore(db_path)
    db.compile_from_yaml("demo", graph_yaml, repo_root=repo_dir)
    lock_file = tmp_path / "anchors.lock.json"
    lock_file.write_text(json.dumps(build_anchor_locks(graph_yaml, repo_dir)), encoding="utf-8")

    # 1. Clean baseline check -> all 3 nodes ok, 0 stale
    r0 = check_anchor_drift(graph_yaml, repo_dir, lock_file_path=lock_file, sqlite_db_path=db_path, repo_id="demo")
    assert r0["summary"]["ok"] == 3
    assert r0["summary"]["stale"] == 0

    # 2. Prepend 5 comment lines -> lines shift by +5 without changing snippet bodies!
    shifted_lines = [f"// Added banner {i}" for i in range(5)] + orig_lines
    cpp_file.write_text("\n".join(shifted_lines) + "\n", encoding="utf-8")
    r_shift = check_anchor_drift(
        graph_yaml,
        repo_dir,
        lock_file_path=lock_file,
        sqlite_db_path=db_path,
        repo_id="demo",
        relocate_yaml=True,
    )
    assert r_shift["summary"]["shifted"] == 3
    assert r_shift["summary"]["stale"] == 0
    assert set(r_shift["yaml_updates"]["relocated_nodes"]) == {"F-GUARD-FOO", "F-BAR-NOP", "J-BAR-BYPASS"}
    updated_doc = yaml.safe_load(graph_yaml.read_text(encoding="utf-8"))
    by_id_after_reloc = {n["id"]: n for n in updated_doc["nodes"]}
    assert "8-11" in by_id_after_reloc["F-GUARD-FOO"]["evidence"]
    assert "12-15" in by_id_after_reloc["F-BAR-NOP"]["evidence"]

    # 3. Modify actual code inside F-GUARD-FOO and F-BAR-NOP -> must trigger `stale` + `upstream_stale` blast radius!
    mutated_lines = list(shifted_lines)
    mutated_lines[8] = "    // developer accidentally deleted CheckPerm()!"
    mutated_lines[12] = "    if (!CheckPerm()) return -1; // developer fixed HandleBar!"
    cpp_file.write_text("\n".join(mutated_lines) + "\n", encoding="utf-8")

    r_stale = check_anchor_drift(
        graph_yaml,
        repo_dir,
        lock_file_path=lock_file,
        sqlite_db_path=db_path,
        repo_id="demo",
        downgrade_yaml=True,
    )
    assert r_stale["summary"]["stale"] >= 2
    stale_map = {item["node_id"]: item for item in r_stale["stale_nodes"]}
    assert "F-GUARD-FOO" in stale_map
    assert "F-BAR-NOP" in stale_map
    assert "J-BAR-BYPASS" in stale_map["F-BAR-NOP"]["downstream_blast_radius"]

    # Verify Markdown slice strips trusted `benign-guard` shield on stale guard node!
    md_slice = db.export_topological_slice("demo")
    assert "stale-guard-untrusted" in md_slice
    assert "代码锚点漂移警告 (STALE)" in md_slice

    # Verify downgraded YAML still passes strict rg_validate!
    merged_clean, _ = load_layered_graph(graph_yaml, strip_layer_meta=True)
    clean_tmp = tmp_path / "clean_after_downgrade.yaml"
    clean_tmp.write_text(yaml.safe_dump(merged_clean, allow_unicode=True, sort_keys=False), encoding="utf-8")
    assert validate_yaml(clean_tmp) == []


def test_staging_state_machine_dedup_signoff_and_gc(tmp_path: Path):
    import yaml

    repo_dir = tmp_path / "repo"
    repo_dir.mkdir()
    (repo_dir / "alive.cpp").write_text("int main() { return 0; }\n", encoding="utf-8")

    graph_yaml = tmp_path / "rg-stage.yaml"
    graph_yaml.write_text(
        yaml.safe_dump(
            {
                "layer": "L2",
                "version": 1,
                "title": "Staging State Machine Test",
                "config": {
                    "required_fields": ["domain", "evidence"],
                    "fact_provenance_values": ["code-mechanism", "code-gap"],
                    "inference_derivation_values": ["deductive"],
                },
                "nodes": [
                    {
                        "id": "F-GAP-01",
                        "domain": "auth",
                        "kind": "fact",
                        "provenance": "code-gap",
                        "title": "待核实权限缺口",
                        "statement": "alive.cpp 尚未校验调用方身份。",
                        "deps": [],
                        "status": "unverified",
                        "evidence": "alive.cpp:1-1",
                    }
                ],
                "changelog": [{"date": "2026-12-29", "change": "Init."}],
            },
            allow_unicode=True,
            sort_keys=False,
        ),
        encoding="utf-8",
    )

    db_path = tmp_path / "stage.sqlite3"
    db = SQLiteGraphStore(db_path)
    db.compile_from_yaml("stage-repo", graph_yaml)

    patch_run1 = {
        "source_run": "run_1",
        "question_candidates": [
            {
                "candidate_id": "CAND-Q-01",
                "candidate_type": "unresolved_question",
                "target_layer": "L2",
                "domain": "auth",
                "suggested_node_id": "Q-AUTH-01",
                "suggested_answer_fact_id": "F-AUTH-ANS-01",
                "fan_in_units": 3,
                "title": "上游建连门禁问题",
                "statement": "零权限客户端能否直接建连？",
                "evidence": "alive.cpp:1-1",
            }
        ],
        "defect_candidates": [
            {
                "candidate_id": "CAND-DEF-01",
                "candidate_type": "promote_existing_gap",
                "target_layer": "L2",
                "domain": "auth",
                "gap_node_id": "F-GAP-01",
                "confidence": 0.75,
                "file": "alive.cpp",
                "lines": "1-1",
                "title": "确认 alive.cpp 缺口",
                "statement": "alive.cpp 确实缺少权限校验。",
                "evidence": "alive.cpp:1-1",
            },
            {
                "candidate_id": "CAND-DEF-02",
                "candidate_type": "new_defect_node",
                "target_layer": "L2",
                "domain": "auth",
                "suggested_fact_id": "F-NEW-DEAD",
                "confidence": 0.70,
                "file": "deleted_module.cpp",
                "lines": "50-60",
                "title": "已删除文件的旧候选",
                "statement": "deleted_module.cpp 旧缺陷。",
                "evidence": "deleted_module.cpp:50-60",
            },
        ],
        "guard_candidates": [
            {
                "candidate_id": "CAND-GRD-01",
                "candidate_type": "low_stability_suspect_fp",
                "target_layer": "L2",
                "domain": "auth",
                "suggested_guard_id": "F-GUARD-01",
                "file": "alive.cpp",
                "lines": "1-1",
                "title": "单轮偶发假阳性",
                "statement": "偶发误报。",
                "evidence": "alive.cpp:1-1",
            }
        ],
    }

    # 1. First upsert -> 4 pending candidates
    u1 = db.upsert_staging_patch("stage-repo", patch_run1)
    assert u1["inserted_pending"] == 4
    assert u1["active_pending_total"] == 4

    # 2. Second upsert from a new run with shuffled candidate_ids -> deduplicates (0 new inserts, hit_count=2)!
    patch_run2 = json.loads(json.dumps(patch_run1))
    patch_run2["source_run"] = "run_2"
    patch_run2["defect_candidates"][0]["candidate_id"] = "CAND-DEF-99"
    u2 = db.upsert_staging_patch("stage-repo", patch_run2)
    assert u2["inserted_pending"] == 0
    assert u2["updated_pending"] == 4
    assert u2["active_pending_total"] == 4
    pend = db.list_staging_candidates("stage-repo", states=("pending",))
    assert all(c["hit_count"] == 2 for c in pend)

    # 3. Sign off CAND-DEF-01 (approve) and CAND-GRD-01 (discard) -> auto-transitions out of pending!
    patch_file = tmp_path / "patch-test.yaml"
    patch_file.write_text(yaml.safe_dump(patch_run1, allow_unicode=True, sort_keys=False), encoding="utf-8")
    apply_res = apply_review_decisions(
        root_yaml_path=graph_yaml,
        patch_yaml_path=patch_file,
        decisions=[
            {"candidate_id": "CAND-DEF-01", "action": "approve"},
            {"candidate_id": "CAND-GRD-01", "action": "discard"},
        ],
        sqlite_db_path=db_path,
        repo_id="stage-repo",
        reviewer="lead-auditor",
    )
    assert apply_res["applied"] == 2
    assert apply_res["staging_transitioned"] == 2
    counts_mid = db.staging_counts("stage-repo")["by_state"]
    assert counts_mid["applied"] == 1
    assert counts_mid["discarded"] == 1
    assert counts_mid["pending"] == 2

    # 4. Re-distill / upsert run_3 -> resolved candidates MUST NOT resurrect as pending!
    patch_run3 = json.loads(json.dumps(patch_run1))
    patch_run3["source_run"] = "run_3"
    u3 = db.upsert_staging_patch("stage-repo", patch_run3)
    assert u3["skipped_already_resolved"] == 2
    assert u3["active_pending_total"] == 2

    # 5. GC step A: dead-file check expires CAND-DEF-02 (`deleted_module.cpp` missing in repo_dir)!
    gc1 = db.gc_staging("stage-repo", repo_root=repo_dir, ttl_days=30.0)
    assert gc1["expired_missing_file"] == 1
    assert gc1["counts_by_state"]["expired"] == 1
    assert gc1["counts_by_state"]["pending"] == 1

    # 6. GC step B: immediate TTL (`max_age_seconds=0`) expires remaining stale pending Q-01 & archives patch-test.yaml!
    gc2 = db.gc_staging("stage-repo", max_age_seconds=0.0, patches_dir=tmp_path)
    assert gc2["expired_by_ttl"] == 1
    assert gc2["counts_by_state"]["pending"] == 0
    assert "patch-test.yaml" in gc2["archived_patch_files"]
    assert (tmp_path / "archived_patches" / "patch-test.yaml").exists()

    # 7. GC step C: purge terminal rows
    gc3 = db.gc_staging("stage-repo", purge_all_terminal=True)
    assert gc3["purged_terminal_rows"] == 4
    assert sum(gc3["counts_by_state"].values()) == 0


def test_scanner_plugin_registry_auto_detect_multi_lang(tmp_path: Path):
    # 1. OpenHarmony C++ SA repository auto-detects `ohos-cpp-sa`
    if BT_REPO.exists():
        ohos_target = BT_REPO
    else:
        ohos_target = tmp_path / "ohos_sa_sample"
        (ohos_target / "services/ipc").mkdir(parents=True)
        (ohos_target / "bundle.json").write_text('{"name": "@ohos/demo"}', encoding="utf-8")
        (ohos_target / "services/ipc/demo_stub.cpp").write_text(
            "int DemoStub::OnRemoteRequest(uint32_t c, MessageParcel& d, MessageParcel& r, MessageOption& o) { return 0; }\n",
            encoding="utf-8",
        )
    bt_rankings = DEFAULT_SCANNER_REGISTRY.detect_rankings(ohos_target)
    assert bt_rankings[0]["plugin_id"] == "ohos-cpp-sa"
    assert bt_rankings[0]["score"] >= 80

    # 2. Java Spring Boot repository auto-detects `java-service` and distinguishes guard vs gap
    java_repo = tmp_path / "order_java_svc"
    (java_repo / "src/main/java/com/demo").mkdir(parents=True)
    (java_repo / "pom.xml").write_text("<project></project>", encoding="utf-8")
    (java_repo / "src/main/java/com/demo/OrderController.java").write_text(
        """package com.demo;
@RestController
public class OrderController {
    @PostMapping("/orders/cancel")
    @PreAuthorize("hasRole('ADMIN')")
    public String cancelAdmin(Long orderId) {
        return "ok";
    }

    @DeleteMapping("/orders/forceDelete")
    public String forceDelete(Long orderId) {
        orderRepo.deleteById(orderId);
        return "deleted";
    }
}
""",
        encoding="utf-8",
    )
    j_rep = DEFAULT_SCANNER_REGISTRY.scan_repository(java_repo)
    assert j_rep.plugin_id == "java-service"
    assert len(j_rep.mechanisms) == 1
    assert j_rep.mechanisms[0]["role"] == "benign_guard"
    assert len(j_rep.gap_seeds) == 1
    assert "forceDelete" in j_rep.gap_seeds[0]["title"]

    # 3. Go Gin service repository auto-detects `go-service`
    go_repo = tmp_path / "wallet_go_svc"
    (go_repo / "internal/wallet").mkdir(parents=True)
    (go_repo / "go.mod").write_text("module demo/wallet\ngo 1.22\n", encoding="utf-8")
    (go_repo / "internal/wallet/handler.go").write_text(
        """package wallet
func ApproveTransfer(c *gin.Context) {
    uid := c.GetString("user_id")
    if !VerifyOwner(uid) { return }
}
func DeleteAccount(c *gin.Context) {
    accID := c.Param("id")
    db.Delete(accID)
}
""",
        encoding="utf-8",
    )
    g_rep = DEFAULT_SCANNER_REGISTRY.scan_repository(go_repo)
    assert g_rep.plugin_id == "go-service"
    assert len(g_rep.mechanisms) == 1
    assert len(g_rep.gap_seeds) == 1
    assert "DeleteAccount" in g_rep.gap_seeds[0]["title"]


def test_custom_yaml_probe_and_rgraph_init_end_to_end(tmp_path: Path):
    import yaml
    from rgraph.cli import main as cli_main

    # 1. Custom YAML probe on a Python reimbursement service (self-approval SoD business rule)
    reimb_repo = tmp_path / "reimburse_app"
    (reimb_repo / "services").mkdir(parents=True)
    (reimb_repo / "services/expense_approval.py").write_text(
        """def approve_normal_claim(claim_id, applicant_id, approver_id):
    if applicant_id != approver_id:
        return commit_approval(claim_id)
    raise PermissionError("Self-approval forbidden")

def approve_fast_track_claim(claim_id, applicant_id, approver_id):
    # Bug: urgent path forgot to check applicant_id != approver_id!
    return commit_approval(claim_id)
""",
        encoding="utf-8",
    )
    probe_path = ROOT / "probes/reimburse_approval.probe.yaml"
    out_reimb = tmp_path / "rgraph_out/reimburse"
    res = init_repository_scaffold(
        repo_root=reimb_repo,
        out_dir=out_reimb,
        extends="core",
        probe_yaml=probe_path,
    )
    assert res["matched_plugin"] == "yaml:reimburse-approval-sod"
    assert res["seeded_mechanisms"] == 1
    assert res["seeded_gap_chains"] == 1
    assert res["locked_anchors"] >= 2
    assert res["rg_validate_passed"] is True
    assert res["elapsed_ms"] < 10000

    # Strict rg_audit check on generated L0 -> L2 scaffold graph (must have 0 WARN!)
    merged_reimb, _ = load_layered_graph(out_reimb / "rg-repo-reimburse-app.yaml", strip_layer_meta=True)
    flat_reimb = tmp_path / "flat_reimburse.yaml"
    flat_reimb.write_text(yaml.safe_dump(merged_reimb, allow_unicode=True, sort_keys=False), encoding="utf-8")
    proc = run_skill_script("rg_audit.py", ["--yaml", str(flat_reimb), "--strict"])
    assert proc.returncode == 0, f"rg_audit strict failed: {proc.stdout}\n{proc.stderr}"

    # 2. CLI `rgraph init --repo ... --extends ohos-sa` on an unfamiliar OpenHarmony C++ SA repo
    ohos_demo = tmp_path / "targetRepo_communication_nfc-master"
    (ohos_demo / "services/ipc/src").mkdir(parents=True)
    (ohos_demo / "services/server/src").mkdir(parents=True)
    (ohos_demo / "bundle.json").write_text('{"name": "@ohos/nfc"}', encoding="utf-8")
    (ohos_demo / "services/ipc/src/nfc_controller_stub.cpp").write_text(
        """int NfcControllerStub::OnRemoteRequest(uint32_t code, MessageParcel& data, MessageParcel& reply, MessageOption& opt) {
    switch (code) {
        case CMD_SET_NFC_STATE: return HandleSetState(data, reply);
        default: return 0;
    }
}
""",
        encoding="utf-8",
    )
    (ohos_demo / "services/server/src/nfc_controller_server.cpp").write_text(
        """int NfcControllerServer::EnableSession(int32_t clientId) {
    return DoEnable(clientId);
}
int NfcControllerServer::DisableSession(int32_t clientId) {
    if (IPCSkeleton::GetCallingUid() != ownerUid_) return -1;
    return DoDisable(clientId);
}
""",
        encoding="utf-8",
    )
    out_nfc = tmp_path / "fresh_workspace/ohos_nfc"
    rc = cli_main([
        "init",
        "--repo",
        str(ohos_demo),
        "--out-dir",
        str(out_nfc),
        "--extends",
        "ohos-sa",
    ])
    assert rc == 0
    assert (out_nfc / "rg-repo-communication-nfc.yaml").exists()
    assert (out_nfc / "domain_routes.json").exists()
    assert (out_nfc / "rgraph.sqlite3").exists()
    assert (out_nfc / "anchors.lock.json").exists()
    assert (out_nfc / "rgraph-workbench.html").exists()

    # Confirm portable `common/` layers were auto-bootstrapped into `fresh_workspace/common/`!
    assert (tmp_path / "fresh_workspace/common/rg-platform-ohos-sa.yaml").exists()
    merged_nfc, chain_nfc = load_layered_graph(out_nfc / "rg-repo-communication-nfc.yaml", strip_layer_meta=True)
    assert [c["layer"] for c in chain_nfc] == ["L0", "L1", "L2"]
    flat_nfc = tmp_path / "flat_nfc.yaml"
    flat_nfc.write_text(yaml.safe_dump(merged_nfc, allow_unicode=True, sort_keys=False), encoding="utf-8")
    assert validate_yaml(flat_nfc) == []
    proc_nfc = run_skill_script("rg_audit.py", ["--yaml", str(flat_nfc), "--strict"])
    assert proc_nfc.returncode == 0, f"rg_audit strict failed on NFC init: {proc_nfc.stdout}\n{proc_nfc.stderr}"


def test_ranked_retrieval_giant_domain_and_cross_dir_symbol_recall(tmp_path: Path):
    import yaml

    # Case A: 105-node single-domain giant Stub (simulating 3,795-line Rosen Stub with 100+ commands).
    # Target command #95 (`TakeSurfaceCapture`) sits near the end; J-CMD-095 has abstract prose while
    # F-CMD-095 holds the concrete symbol `TakeSurfaceCapture`.
    nodes = [
        {
            "id": "F-CORE-AUTHZ-01",
            "layer": "L0",
            "domain": "core",
            "kind": "fact",
            "provenance": "code-mechanism",
            "title": "跨租户写操作或敏感读取必须核验调用方身份",
            "statement": "多租户系统服务处理敏感接口时必须核验调用方权限或资源归属。",
            "deps": [],
            "status": "verified",
            "basis": "stated",
            "evidence": "L0 core security axiom",
        }
    ]
    for i in range(1, 101):
        sym = "TakeSurfaceCapture" if i == 95 else f"HandleDummyCommand{i:03d}"
        code_enum = "TAKE_SURFACE_CAPTURE" if i == 95 else f"CMD_DUMMY_{i:03d}"
        nodes.append({
            "id": f"F-CMD-{i:03d}",
            "domain": "rs-giant-conn",
            "kind": "fact",
            "provenance": "code-gap",
            "title": f"命令分支 {i:03d} 静态缺口记录",
            "statement": f"连接分发器处理命令枚举 {code_enum} 时直接转发至函数 {sym} 且未见系统身份核验。",
            "deps": [],
            "status": "unverified",
            "evidence": f"rosen/zidl/rs_giant_stub.cpp:{i * 30}-{i * 30 + 18} ({sym})",
        })
    # Add concluding conditional deduction on #95 with NO mention of `TakeSurfaceCapture` in its own text
    # to verify Refinement #3 (1-hop upward score propagation Fact -> Inference)!
    nodes.append({
        "id": "J-CMD-095",
        "domain": "rs-giant-conn",
        "kind": "inference",
        "derivation": "deductive",
        "title": "第 95 号屏幕捕获通道可被非特权进程越权触发",
        "statement": "在上述分发分支放行且下游实现无二次权限校验的前提下，普通应用可直接触发敏感屏幕内容捕获。",
        "deps": ["F-CORE-AUTHZ-01", "F-CMD-095"],
        "status": "conditional",
        "evidence": "rosen/zidl/rs_giant_stub.cpp:2850-2868",
    })

    g_yaml = tmp_path / "giant.yaml"
    g_yaml.write_text(
        yaml.safe_dump(
            {"layer": "L2", "version": 1, "title": "Giant Stub Graph", "nodes": nodes},
            allow_unicode=True,
            sort_keys=False,
        ),
        encoding="utf-8",
    )
    g_db = tmp_path / "giant.sqlite3"
    db = SQLiteGraphStore(g_db)
    db.compile_from_yaml("giant", g_yaml)

    sliced = db.retrieve_ranked_slice(
        "giant",
        stage="hunt",
        query="Audit TAKE_SURFACE_CAPTURE authorization in TakeSurfaceCapture at lines 2850-2868",
        file_paths=["rosen/zidl/rs_giant_stub.cpp"],
        max_nodes=10,
        max_chars=3200,
    )
    packed = sliced["packed_ids"]
    assert len(packed) <= 10
    assert len(sliced["markdown"]) <= 3200
    assert "F-CMD-095" in packed, f"Expected F-CMD-095 in top-10 ranked slice, got {packed}"
    assert "J-CMD-095" in packed, f"Upward propagation must pull concluding J-CMD-095 into slice, got {packed}"
    assert "F-CORE-AUTHZ-01" in packed, "Ancestor closure must pack L0 premise F-CORE-AUTHZ-01"
    # Topological ordering check: premises appear before J-CMD-095, and markdown ends cleanly
    assert packed.index("F-CORE-AUTHZ-01") < packed.index("J-CMD-095")
    assert packed.index("F-CMD-095") < packed.index("J-CMD-095")

    # Case B: Cross-directory implicit call recall WITHOUT domain_routes.json!
    # Create an unmapped caller file `services/new_profile/foo_profile_server.cpp` calling `GetDeviceRealAddr`
    fake_repo = tmp_path / "bt_caller_repo"
    (fake_repo / "services/new_profile").mkdir(parents=True)
    caller_rel = "services/new_profile/foo_profile_server.cpp"
    (fake_repo / caller_rel).write_text(
        """int FooProfileServer::ConnectPeer(const std::string& virtAddr) {
    std::string realAddr;
    int ret = BluetoothDeviceManager::GetInstance().GetDeviceRealAddr(virtAddr, realAddr);
    if (ret == RET_NO_EXIST) return -1;
    return DoConnect(realAddr);
}
""",
        encoding="utf-8",
    )
    bt_db = SQLiteGraphStore(tmp_path / "bt_ranked.sqlite3")
    bt_db.compile_from_yaml("ohos-bluetooth", BT_LAYERED_YAML)  # Intentionally NO domain_routes.json!
    val_slice = bt_db.retrieve_ranked_slice(
        "ohos-bluetooth",
        stage="validate",
        query="Candidate claim: ConnectPeer only checks RET_NO_EXIST on GetDeviceRealAddr at foo_profile_server.cpp:1-6",
        file_paths=[caller_rel],
        source_root=fake_repo,
        max_nodes=12,
        max_chars=5000,
    )
    assert "F-PRIV-02" in val_slice["packed_ids"], (
        f"Cross-directory symbol recall must pull GetDeviceRealAddr benign_guard F-PRIV-02 without routes! Got: {val_slice['packed_ids']}"
    )


def test_sarif_v2_1_0_adapter_and_zero_hardcoded_paths(tmp_path: Path):
    import yaml
    from rgraph.cli import main as cli_main

    # 1. Assert zero `/root/liqiang` hardcoded strings across the entire `rgraph` package!
    rgraph_pkg_dir = Path(__file__).resolve().parent.parent / "rgraph"
    for py_file in rgraph_pkg_dir.rglob("*.py"):
        if "_bundled" in py_file.parts:
            continue
        txt = py_file.read_text(encoding="utf-8")
        assert "/root/liqiang" not in txt, f"Hardcoded /root/liqiang found in {py_file}"

    assert (resolve_skill_root() / "scripts" / "rg_validate.py").exists()

    # 2. Test OASIS SARIF v2.1.0 ingestion (CodeQL/Semgrep finding + accepted FP suppression + notification gap)
    sarif_doc = {
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "CodeQL-OHOS",
                        "rules": [
                            {
                                "id": "ohos/missing-ipc-permission",
                                "shortDescription": {"text": "Missing IPC caller permission check"},
                                "defaultConfiguration": {"level": "error"},
                            },
                            {
                                "id": "ohos/missing-pid-check",
                                "shortDescription": {"text": "Missing inline IsValidCallingPid check"},
                                "defaultConfiguration": {"level": "warning"},
                            },
                        ],
                    }
                },
                "results": [
                    {
                        "ruleId": "ohos/missing-ipc-permission",
                        "level": "error",
                        "message": {
                            "text": "IVSYNC_CONNECTION_SET_NATIVE_DVSYNC_SWITCH dispatches SetNativeDVSyncSwitch without CheckCallingPermission."
                        },
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {
                                        "uri": "rosen/modules/composer/vsync/src/vsync_connection_stub.cpp"
                                    },
                                    "region": {
                                        "startLine": 161,
                                        "endLine": 173,
                                        "snippet": {"text": "case IVSYNC_CONNECTION_SET_NATIVE_DVSYNC_SWITCH:"},
                                    },
                                }
                            }
                        ],
                        "codeFlows": [{"threadFlows": [{"locations": []}]}],
                    },
                    {
                        "ruleId": "ohos/missing-pid-check",
                        "level": "warning",
                        "message": {"text": "ReadGameStateDataRs does not check callingPid."},
                        "locations": [
                            {
                                "physicalLocation": {
                                    "artifactLocation": {
                                        "uri": "rosen/modules/render_service/main/render_server/transaction/zidl/rs_client_to_service_connection_stub.cpp"
                                    },
                                    "region": {"startLine": 3781, "endLine": 3790},
                                }
                            }
                        ],
                        "suppressions": [
                            {
                                "kind": "external",
                                "status": "accepted",
                                "justification": "REPORT_EVENT_GAMESTATE 已在 AccessVerifier 入口强制校验 IsSystemCalling 拦截普通进程。",
                            }
                        ],
                    },
                ],
                "invocations": [
                    {
                        "executionSuccessful": True,
                        "toolExecutionNotifications": [
                            {
                                "descriptor": {"id": "gap-1"},
                                "message": {
                                    "text": "Unresolved build flag: whether ENABLE_IPC_SECURITY is always active in RSInterfaceCodeAccessVerifierBase."
                                },
                            },
                            {
                                "descriptor": {"id": "gap-2"},
                                "message": {
                                    "text": "Unresolved build flag: ENABLE_IPC_SECURITY default policy in access_verifier_base."
                                },
                            },
                        ],
                    }
                ],
            }
        ],
    }
    sarif_path = tmp_path / "codeql_graphic2d.sarif"
    sarif_path.write_text(json.dumps(sarif_doc, ensure_ascii=False, indent=2), encoding="utf-8")

    # Convert SARIF -> canonical AuditFeedbackEvent JSONL via CLI
    events_jsonl = tmp_path / "events.jsonl"
    assert cli_main(["convert-events", "--in", str(sarif_path), "--out", str(events_jsonl)]) == 0
    fmt, loaded_evs = load_audit_events(events_jsonl)
    assert fmt == "events"
    assert len(loaded_evs) == 4

    # Distill directly from SARIF v2.1.0 into Staging Patch YAML!
    patch_out = tmp_path / "patch-from-sarif.yaml"
    gfx_yaml = RG_ROOT / "ohos_graphic2d/rg-repo-ohos-graphic2d.yaml"
    summary = distill_ab_results(sarif_path, patch_out, graph_yaml_path=gfx_yaml if gfx_yaml.exists() else None)
    assert summary["input_format"] == "sarif"
    assert summary["defect_candidates"] == 1
    assert summary["guard_candidates"] == 1
    assert summary["question_candidates"] == 1
    pdata = yaml.safe_load(patch_out.read_text(encoding="utf-8"))
    assert pdata["guard_candidates"][0]["candidate_type"] == "triaged_fp_to_benign_guard"


def test_automatic_l2_invariant_miner_auto_and_staging_kanban(tmp_path: Path):
    import yaml
    from rgraph import apply_review_decisions, init_repository_scaffold, load_layered_graph, mine_l2_invariants
    from rgraph.skill_bridge import run_skill_script, validate_yaml

    # Build a synthetic multi-endpoint service repo where 2 endpoints check ownership and 1 forgets
    svc_repo = tmp_path / "order_service_repo"
    (svc_repo / "services").mkdir(parents=True)
    (svc_repo / "services/order_handler.py").write_text(
        """def update_order_address(order_id, caller_uid, addr):
    if not VerifyOrderOwner(order_id, caller_uid):
        raise PermissionError("not owner")
    return db_save(order_id, addr)

def cancel_order(order_id, caller_uid):
    if not VerifyOrderOwner(order_id, caller_uid):
        raise PermissionError("not owner")
    return db_cancel(order_id)

def force_refund_order(order_id, caller_uid):
    return db_refund(order_id)
""",
        encoding="utf-8",
    )

    def mock_llm(prompt: str, sys_prompt: str, creds: dict) -> dict:
        assert "VerifyOrderOwner" in prompt
        return {
            "facts": [
                {
                    "local_key": "F1",
                    "title": "订单状态变更接口通过 VerifyOrderOwner 校验调用方归属",
                    "statement": "update_order_address 与 cancel_order 在执行订单写操作前均调用 VerifyOrderOwner 核对 caller_uid。",
                    "provenance": "code-mechanism",
                    "is_benign_guard": True,
                    "evidence": "services/order_handler.py:1-9",
                },
                {
                    "local_key": "F_FAKE",
                    "title": "幻觉编造的不存在文件锚点必须被自动拦截丢弃",
                    "statement": "这条幻觉节点的路径在仓库里不存在。",
                    "provenance": "code-mechanism",
                    "is_benign_guard": False,
                    "evidence": "services/nonexistent_ghost_file.py:888-999",
                },
            ],
            "invariants": [
                {
                    "local_key": "INV1",
                    "title": "订单写操作接口在变更或退款前必须通过 VerifyOrderOwner 核验归属",
                    "statement": "本服务所有接收 order_id 与 caller_uid 执行状态修改或资金退回的接口均须前置调用 VerifyOrderOwner。",
                    "fact_keys": ["F1"],
                    "base_deps": ["F-CORE-AUTHZ-01"],
                    "evidence": "services/order_handler.py:1-9",
                }
            ],
            "gaps": [
                {
                    "gap_title": "force_refund_order 执行退款前未调用 VerifyOrderOwner 核验归属",
                    "gap_statement": "force_refund_order 接收外部 order_id 后直接调用 db_refund 而未核对 caller_uid。",
                    "deduction_title": "非订单所有者可调用 force_refund_order 跨租户触发任意订单退款",
                    "deduction_statement": "在 force_refund_order 缺失 VerifyOrderOwner 且下游无二次校验的前提下，普通用户可越权退回他人订单。",
                    "violated_invariant_key": "INV1",
                    "evidence": "services/order_handler.py:11-12",
                }
            ],
        }

    # 1. Test `init_repository_scaffold(..., mine=True, mine_mode="auto")`
    out_auto = tmp_path / "graphs/order_auto"
    res_auto = init_repository_scaffold(
        repo_root=svc_repo,
        out_dir=out_auto,
        extends="core",
        mine=True,
        mine_mode="auto",
        llm_caller=mock_llm,
    )
    ms = res_auto["mine_summary"]
    assert ms["mined_invariants"] == 1
    assert ms["mined_facts"] == 1
    assert ms["dropped_unanchored"] == 1  # Hallucinated file dropped!
    assert (out_auto / "sync_meta.json").exists()
    wb_txt = (out_auto / "rgraph-workbench.html").read_text(encoding="utf-8")
    assert "本仓业务不变量清单" in wb_txt
    assert "VerifyOrderOwner" in wb_txt

    merged_auto, _ = load_layered_graph(out_auto / "rg-repo-order-service-repo.yaml", strip_layer_meta=True)
    flat_p = tmp_path / "flat_mined.yaml"
    flat_p.write_text(yaml.safe_dump(merged_auto, allow_unicode=True, sort_keys=False), encoding="utf-8")
    assert validate_yaml(flat_p) == []
    proc = run_skill_script("rg_audit.py", ["--yaml", str(flat_p), "--strict"])
    assert proc.returncode == 0, f"rg_audit strict failed: {proc.stdout}\n{proc.stderr}"

    # 2. Test `mode="staging"` -> pushes `CAND-INV-01` to Kanban staging queue -> human approves into L2!
    out_stg = tmp_path / "graphs/order_staging"
    init_repository_scaffold(repo_root=svc_repo, out_dir=out_stg, extends="core", empty=True)
    l2_stg = out_stg / "rg-repo-order-service-repo.yaml"
    db_stg = out_stg / "rgraph.sqlite3"
    stg_res = mine_l2_invariants(
        repo_root=svc_repo,
        l2_yaml_path=l2_stg,
        sqlite_db_path=db_stg,
        mode="staging",
        llm_caller=mock_llm,
    )
    assert stg_res["mined_invariants"] == 1
    apply_res = apply_review_decisions(
        root_yaml_path=l2_stg,
        patch_yaml_path=out_stg / "patch-mined-invariants.yaml",
        decisions=[{"candidate_id": "CAND-INV-01", "action": "approve"}],
        sqlite_db_path=db_stg,
        repo_root=svc_repo,
    )
    assert apply_res["applied"] == 1
    merged_after, _ = load_layered_graph(l2_stg)
    invs_after = [n for n in merged_after["nodes"] if n.get("kind") == "inference" and n.get("derivation") == "defeasible"]
    assert len(invs_after) == 1



def test_standalone_package_hygiene(tmp_path: Path, monkeypatch):
    import rgraph
    import rgraph.workbench as wb
    from rgraph.miner import resolve_llm_credentials

    assert rgraph.__version__ == "0.2.0"
    assert wb._WORKBENCH_TEMPLATE_PATH.is_file()
    assert len(Path(wb.__file__).read_text(encoding="utf-8").splitlines()) < 400

    pkg_dir = Path(rgraph.__file__).resolve().parent
    for py_file in pkg_dir.rglob("*.py"):
        if "_bundled" in py_file.parts:
            continue
        txt = py_file.read_text(encoding="utf-8")
        for forbidden in ("/root/liqiang", "TheHive-main", "openlux.ai"):
            assert forbidden not in txt, f"Coupled literal {forbidden!r} found in {py_file}"

    custom_env = tmp_path / "custom.env"
    custom_env.write_text(
        "RGRAPH_API_KEY=sk-test-standalone\nRGRAPH_BASE_URL=https://llm.example.org\nRGRAPH_MODEL=test-model-v1\n",
        encoding="utf-8",
    )
    for k in ("RGRAPH_API_KEY", "OPENAI_API_KEY", "LLM_API_KEY", "AGENT_API_KEY", "RGRAPH_BASE_URL", "OPENAI_BASE_URL", "RGRAPH_MODEL", "OPENAI_MODEL"):
        monkeypatch.delenv(k, raising=False)
    creds = resolve_llm_credentials(env_file=custom_env)
    assert creds == {
        "api_key": "sk-test-standalone",
        "base_url": "https://llm.example.org/v1",
        "model": "test-model-v1",
    }
