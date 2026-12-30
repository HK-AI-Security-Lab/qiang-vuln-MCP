"""Distill audit runs into epistemically isolated Staging Patches + high-fan-in Questions.

Key safety & induction principles:
  1. Physical Staging Isolation: NEVER mutates verified nodes in any main graph YAML.
     Emits ``patch-<run_id>.yaml`` solely for human review in the Visual Workbench or CLI.
  2. High-Fan-In Unanswered Question Induction (Bipartite Anchor Clustering):
     - Harvests structured ``gaps_observed`` (Hunt) and ``missing_preconditions`` (Validate)
       rather than noisy raw CoT question marks.
     - Filters out dynamic-harness boilerplate and single-file horizontal grep clues
       (leaving single-file task scheduling to TheHive's native 04-gapfill stage).
     - Clusters remaining unresolved boundaries into:
         (a) Upstream Shared Attack-Surface Questions (fan_in >= 2 distinct tasks/modules)
         (b) Cross-Repo External Platform Interface Contracts (L1 platform candidates)
  3. Three-Bucket Review Queue:
     - ``question_candidates``: high-fan-in Q-* bottlenecks to answer once for the whole repo/platform
     - ``defect_candidates``: existing F-GAP-* promotions or newly discovered out-of-graph defects
     - ``guard_candidates``: refuted unverified hypotheses or false-positive defenses -> benign_guard
"""

from __future__ import annotations

import glob
import json
import re
import time
from pathlib import Path
from typing import Any

import yaml

from .events import AuditFeedbackEvent, load_audit_events
from .store import load_layered_graph

# Canonical architectural / interface boundary clusters for bipartite fan-in induction.
# Note: single-file horizontal grep pointers are intentionally NOT matched here so they stay
# in TheHive's 04-gapfill queue rather than polluting the reusable domain graph.
_BOUNDARY_ANCHOR_RULES: list[dict[str, Any]] = [
    {
        "anchor_key": "upstream_samgr_profile_proxy",
        "repo_hint": "bluetooth",
        "category": "upstream_attack_surface",
        "target_layer": "L2",
        "suggested_node_id": "Q-UP-PROXY-01",
        "suggested_fact_id": "F-AUTHZ-05",
        "domain": "ipc-authz",
        "patterns": [r"\bsamgr\b", r"getprofileproxy", r"getprofile\b", r"sa_profile", r"obtain.*proxy", r"reach.*stub"],
        "min_fan_in": 2,
        "title": "零权限进程通过 BluetoothHost::GetProfile 或 SAMGR 获取子 Profile 代理是否存在上游门禁",
        "statement": "未持有任何蓝牙权限的第三方应用调用 BluetoothHostStub::GET_PROFILE 或通过 SAMGR 查询时，能否直接取得 Socket、HFP-HF、HID-Host 等子服务的 IRemoteObject 代理句柄？",
        "evidence": "关联 services/bluetooth/server/src/bluetooth_host_server.cpp (GetProfile) 与 sa_profile 配置",
    },
    {
        "anchor_key": "external_accesstoken_apiversion",
        "repo_hint": None,
        "category": "external_interface_contract",
        "target_layer": "L1",
        "suggested_node_id": "Q-PLAT-APIVER-01",
        "suggested_fact_id": "F-PLAT-APIVER-01",
        "domain": "ipc-authz",
        "patterns": [r"getapiversion", r"api_version_10", r"targetapiversion", r"apiversion\s*<\s*10"],
        "min_fan_in": 1,
        "title": "OpenHarmony 对 targetAPIVersion 低于 10 的零权限 HAP 安装策略与 GetApiVersion 返回契约",
        "statement": "在目标 OpenHarmony 系统中，targetAPIVersion 低于 10 且未声明蓝牙权限的第三方 HAP 是否允许安装运行，且 AccessTokenKit 对其返回的 API 版本值是否确定小于 10？",
        "evidence": "跨仓外部接口契约：security_access_token 与 bundle_framework",
    },
    {
        "anchor_key": "device_mgr_random_addr_unpriv",
        "repo_hint": "bluetooth",
        "category": "upstream_attack_surface",
        "target_layer": "L2",
        "suggested_node_id": "Q-UP-RANDADDR-01",
        "suggested_fact_id": "F-PRIV-03",
        "domain": "mac-privacy",
        "patterns": [r"converttorandomaddress", r"getdevicerandomaddr"],
        "min_fan_in": 2,
        "title": "BluetoothDeviceManager::ConvertToRandomAddress 对零权限客户端 tokenId 是否恒返回有效随机地址",
        "statement": "当观察者回调传入零权限进程的 tokenId 调用 ConvertToRandomAddress 时，BluetoothDeviceManager 是否不校验蓝牙权限即生成虚拟随机地址并返回真？",
        "evidence": "关联 services/bluetooth/server/src/bluetooth_device_manager.cpp (ConvertToRandomAddress)",
    },
    {
        "anchor_key": "external_refbase_wptr_deref",
        "repo_hint": None,
        "category": "external_interface_contract",
        "target_layer": "L1",
        "suggested_node_id": "Q-PLAT-WPTR-01",
        "suggested_fact_id": "F-PLAT-WPTR-01",
        "domain": "lifecycle-core",
        "patterns": [r"\bwptr\b", r"refbase", r"promote\b"],
        "min_fan_in": 1,
        "title": "OpenHarmony c_utils 中 wptr 在目标 RefBase 强引用归零后直接解引用的精确行为契约",
        "statement": "OpenHarmony c_utils 的 wptr 模板在所指 RefBase 对象强引用计数归零析构后，未调 promote 直接调用 operator-> 返回空指针还是悬垂地址？",
        "evidence": "跨仓外部组件契约：commonlibrary/c_utils/base/include/refbase.h",
    },
    {
        "anchor_key": "rs_ipc_security_macro_contract",
        "repo_hint": "graphic",
        "category": "upstream_attack_surface",
        "target_layer": "L2",
        "suggested_node_id": "Q-GFX-IPCSEC-01",
        "suggested_fact_id": "F-GFX-VER-04",
        "domain": "rs-ipc-verifier",
        "patterns": [r"enable_ipc_security", r"access_verifier_base", r"permissionrsirenderservice"],
        "min_fan_in": 2,
        "title": "量产编译配置下 ENABLE_IPC_SECURITY 宏开关状态及未显式映射命令码的默认放行或拦截契约",
        "statement": "在 OpenHarmony 标准发行版构建中 ENABLE_IPC_SECURITY 是否恒开启，且 RSInterfaceCodeAccessVerifierBase 对未列入权限映射向量的命令码是否严格以 IsExclusiveVerificationPassed 结果为准？",
        "evidence": "关联 rosen/modules/render_service_base/src/ipc_security/rs_ipc_interface_code_access_verifier_base.cpp 与 BUILD.gn",
    },
    {
        "anchor_key": "upstream_rs_connection_reachability",
        "repo_hint": "graphic",
        "category": "upstream_attack_surface",
        "target_layer": "L2",
        "suggested_node_id": "Q-GFX-UPCONN-01",
        "suggested_fact_id": "F-GFX-VER-05",
        "domain": "rs-ipc-verifier",
        "patterns": [r"obtain.*rsclientto", r"obtain.*vsync_connection", r"obtain.*ivsync", r"obtain.*proxy", r"ordinary.*hap.*obtain", r"create_vsync_connection"],
        "min_fan_in": 2,
        "title": "零权限第三方 HAP 获取 RSClientToServiceConnection、RSClientToRenderConnection 与 VSyncConnection 代理的上游建连门禁",
        "statement": "未声明任何特权权限的普通第三方应用在初始化 UI 或通过 SAMGR 连接 render_service 时，是否可无条件取得上述三大连接 Stub 的远程代理句柄？",
        "evidence": "关联 rosen/modules/render_service/core/transaction/rs_render_service_stub.cpp (CREATE_CONNECTION) 与 CREATE_VSYNC_CONNECTION",
    },
    {
        "anchor_key": "rs_typeface_pid0_cache_contract",
        "repo_hint": "graphic",
        "category": "upstream_attack_surface",
        "target_layer": "L2",
        "suggested_node_id": "Q-GFX-PID0FONT-01",
        "suggested_fact_id": "F-GFX-SVC-04",
        "domain": "rs-service-conn",
        "patterns": [r"rstypefacecache.*0", r"upper 32 bits.*0", r"pid-0.*typeface", r"preloaded.*font"],
        "min_fan_in": 2,
        "title": "RSTypefaceCache 中高 32 位 PID 为 0 的字体项来源及客户端断连清理对 PID 0 孤儿项的回收契约",
        "statement": "RSTypefaceCache 是否存在系统预置的 PID 0 共享字体项，且普通进程通过 TF_ASYNC 注册的 PID 0 字体项在进程退出调用 RemoveDrawingTypefacesByPid(remotePid_) 时是否会永久逃逸回收？",
        "evidence": "关联 rosen/modules/render_service_base/src/render/rs_typeface_cache.cpp:320-325,526-535 与 rs_client_to_service_connection.cpp:205",
    },
    {
        "anchor_key": "external_dvsync_lib_inner_contract",
        "repo_hint": "graphic",
        "category": "external_interface_contract",
        "target_layer": "L2",
        "suggested_node_id": "Q-GFX-DVSYNCLIB-01",
        "suggested_fact_id": "F-GFX-VSYNC-02",
        "domain": "rs-vsync-de",
        "patterns": [r"dvsynclibmanager", r"fromwhom::inner", r"setappdvsyncswitch"],
        "min_fan_in": 2,
        "title": "外部动态库 libdvsync.z.so (DVSyncLibManager::SetAppDVSyncSwitch) 对 FromWhom::INNER 与 isNative 参数的特权调度契约",
        "statement": "当 VSyncDistributor 向外部闭源或独立组件 DVSyncLibManager 传入伪造的 FromWhom::INNER 或 isNative 为真时，底层帧调度器是否赋予其覆盖全局或绕过前台限制的更高特权？",
        "evidence": "跨组件动态库接口契约：rosen/modules/composer/vsync/src/dvsync_lib_manager.cpp (dlopen libdvsync.z.so)",
    },
]

_NOISE_GAP_RE = re.compile(
    r"(no dynamic|no runnable|no project binary|live_target|two-app harness|exploration budget exhausted before dynamic)",
    re.I,
)


def _iter_arms_from_data(data: dict[str, Any]) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Support both single-trial (ab_results.json) and multi-trial (multi_ab_results.json)."""
    hunt_arms: list[dict[str, Any]] = []
    val_arms: list[dict[str, Any]] = []
    if isinstance(data.get("trials"), dict):
        for tk, tv in data["trials"].items():
            if not isinstance(tv, dict):
                continue
            if isinstance(tv.get("hunt_rg"), dict):
                hunt_arms.append({**tv["hunt_rg"], "_trial": tk})
            elif isinstance(tv.get("hunt_b0"), dict):
                hunt_arms.append({**tv["hunt_b0"], "_trial": tk})
            if isinstance(tv.get("validate_rg"), dict):
                val_arms.append({**tv["validate_rg"], "_trial": tk})
    else:
        for k in ("hunt_rg", "hunt_b0"):
            if isinstance(data.get(k), dict):
                hunt_arms.append({**data[k], "_trial": "trial_1"})
        for k in ("validate_rg", "validate_b0"):
            if isinstance(data.get(k), dict):
                val_arms.append({**data[k], "_trial": "trial_1"})
    return hunt_arms, val_arms


def _harvest_artifact_gaps(runs_dir: Path | None) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Harvest structured gaps_observed and missing_preconditions from artifact JSONLs if present."""
    gaps: list[dict[str, Any]] = []
    preconds: list[dict[str, Any]] = []
    if not runs_dir or not runs_dir.exists():
        return gaps, preconds

    for p_str in sorted(glob.glob(str(runs_dir / "*hunt_rg*/results/*/hunt/*.jsonl"))):
        p = Path(p_str)
        task_id = p.stem
        trial = p.parts[-5] if len(p.parts) >= 5 else "run"
        for ln in p.read_text(encoding="utf-8", errors="replace").splitlines():
            if '"final_payload"' not in ln:
                continue
            try:
                ev = json.loads(ln)
            except json.JSONDecodeError:
                continue
            if ev.get("kind") == "final_payload":
                for g in (ev.get("payload") or {}).get("gaps_observed") or []:
                    gaps.append({
                        "trial": trial,
                        "unit_id": task_id,
                        "target": str(g.get("file_or_subsystem") or ""),
                        "text": str(g.get("reason") or ""),
                        "attack_class": str(g.get("suggested_attack_class") or ""),
                    })

    for p_str in sorted(glob.glob(str(runs_dir / "*validate_rg*/results/*/validate/*.jsonl"))):
        p = Path(p_str)
        fid = p.stem
        trial = p.parts[-5] if len(p.parts) >= 5 else "run"
        for ln in p.read_text(encoding="utf-8", errors="replace").splitlines():
            if '"final_payload"' not in ln:
                continue
            try:
                ev = json.loads(ln)
            except json.JSONDecodeError:
                continue
            if ev.get("kind") == "final_payload":
                for mp in (ev.get("payload") or {}).get("missing_preconditions") or []:
                    preconds.append({
                        "trial": trial,
                        "unit_id": fid,
                        "target": fid,
                        "text": str(mp),
                    })
    return gaps, preconds


def mine_unresolved_questions(
    gaps: list[dict[str, Any]],
    preconds: list[dict[str, Any]],
    existing_node_ids: set[str],
    *,
    repo_scope: str = "",
) -> list[dict[str, Any]]:
    """Cluster recurring unresolved boundaries by task/finding bipartite fan-in."""
    records = [*gaps, *preconds]
    buckets: dict[str, dict[str, Any]] = {}
    scope_low = repo_scope.lower()

    for rec in records:
        combined = f"{rec.get('target', '')} {rec.get('text', '')}"
        if _NOISE_GAP_RE.search(combined):
            continue
        low = combined.lower()
        for rule in _BOUNDARY_ANCHOR_RULES:
            rh = rule.get("repo_hint")
            if rh and scope_low and rh not in scope_low:
                continue
            if any(re.search(pat, low) for pat in rule["patterns"]):
                b = buckets.setdefault(rule["anchor_key"], {
                    "rule": rule,
                    "units": set(),
                    "trials": set(),
                    "total_hits": 0,
                    "samples": [],
                })
                b["units"].add(str(rec["unit_id"]))
                b["trials"].add(str(rec["trial"]))
                b["total_hits"] += 1
                sample = f"[{rec['unit_id']}] {rec['text'].strip()[:180]}"
                if sample not in b["samples"] and len(b["samples"]) < 4:
                    b["samples"].append(sample)

    out: list[dict[str, Any]] = []
    idx = 1
    for b in sorted(buckets.values(), key=lambda x: (-len(x["units"]), -x["total_hits"])):
        rule = b["rule"]
        fan_in = len(b["units"])
        if fan_in < int(rule["min_fan_in"]):
            continue
        qid = rule["suggested_node_id"]
        out.append({
            "candidate_id": f"CAND-Q-{idx:02d}",
            "candidate_type": "unresolved_question",
            "category": rule["category"],
            "already_in_graph": qid in existing_node_ids,
            "suggested_node_id": qid,
            "suggested_answer_fact_id": rule["suggested_fact_id"],
            "target_layer": rule["target_layer"],
            "domain": rule["domain"],
            "fan_in_units": fan_in,
            "total_mentions": b["total_hits"],
            "affected_units": sorted(b["units"]),
            "title": rule["title"],
            "statement": rule["statement"],
            "evidence": rule["evidence"],
            "sample_agent_gaps": b["samples"],
        })
        idx += 1
    return out


def distill_ab_results(
    ab_json_path: str | Path,
    output_patch_yaml: str | Path,
    *,
    graph_yaml_path: str | Path | None = None,
    runs_dir: str | Path | None = None,
    sqlite_db_path: str | Path | None = None,
    repo_id: str | None = None,
    ttl_days: float = 30.0,
    input_format: str = "auto",
) -> dict[str, Any]:
    """Build a human-reviewable Staging Patch YAML from TheHive, SARIF v2.1.0, or AuditFeedbackEvent streams."""
    src = Path(ab_json_path).resolve()
    detected_fmt, events = load_audit_events(src, runs_dir=runs_dir, fmt=input_format)

    existing_by_id: dict[str, dict[str, Any]] = {}
    if graph_yaml_path and Path(graph_yaml_path).exists():
        merged, _ = load_layered_graph(graph_yaml_path)
        existing_by_id = {n["id"]: n for n in merged.get("nodes") or []}

    finding_trials = {ev.trial_id for ev in events if ev.event_kind == "finding"}
    n_trials = max(1, len(finding_trials))

    # 1. Deduplicate & score high-confidence findings across trials / SARIF runs
    grouped_findings: dict[tuple[str, int], dict[str, Any]] = {}
    for ev in events:
        if ev.event_kind != "finding":
            continue
        if ev.evidence_level not in ("source_to_sink", "reproduced", "lightweight_probe"):
            continue
        conf = float(ev.confidence or 0.0)
        if conf < 0.50:
            continue
        rel_file = str(ev.file or "")
        ls = int(ev.line_start or 0)
        bucket_line = (ls // 25) * 25
        key = (rel_file, bucket_line)
        entry = grouped_findings.setdefault(key, {
            "task_id": ev.unit_id,
            "file": rel_file,
            "line_start": ls,
            "line_end": int(ev.line_end or ls),
            "vuln_class": ev.vuln_class,
            "severity": ev.severity,
            "max_confidence": conf,
            "trials": set(),
            "description": str(ev.description or ev.title or ""),
            "evidence_snippet": str(ev.code_snippet or ""),
        })
        entry["trials"].add(ev.trial_id)
        entry["max_confidence"] = max(entry["max_confidence"], conf)
        if len(str(ev.code_snippet or "")) > len(entry["evidence_snippet"]):
            entry["evidence_snippet"] = str(ev.code_snippet or "")

    # Map existing unverified F-GAP-* nodes by file:line proximity so we know which ones are promotions vs brand-new!
    unverified_gaps = [
        n for n in existing_by_id.values()
        if n.get("kind") == "fact" and n.get("status") == "unverified"
    ]
    conditional_infs = [
        n for n in existing_by_id.values()
        if n.get("kind") == "inference" and n.get("status") in {"conditional", "unverified"}
    ]

    defect_candidates: list[dict[str, Any]] = []
    d_idx = 1
    for entry in sorted(grouped_findings.values(), key=lambda x: (-len(x["trials"]), -x["max_confidence"])):
        fname = Path(entry["file"]).name
        ls, le = entry["line_start"], entry["line_end"]

        # Skip single-trial low-stability noise if multi-trial (e.g. 1/3 FPs in Bluetooth or 1/2 GET_MEMORY_GRAPHIC in Graphic2D)
        if n_trials >= 2 and len(entry["trials"]) < 2:
            continue

        matched_gap = None
        for g in unverified_gaps:
            ev = str(g.get("evidence") or "")
            for seg in re.findall(rf"{re.escape(fname)}:([0-9,\-]+)", ev):
                for m in re.finditer(r"(\d+)-(\d+)", seg):
                    gs, ge = int(m.group(1)), int(m.group(2))
                    if not (le < gs - 15 or ls > ge + 15):
                        matched_gap = g
                        break
                if matched_gap:
                    break
            if matched_gap:
                break

        # Skip defects whose code-gap is ALREADY verified in the current graph!
        already_verified = False
        for vn in existing_by_id.values():
            if vn.get("status") == "verified" and vn.get("role") != "benign_guard" and vn.get("provenance") == "code-gap":
                ev = str(vn.get("evidence") or "")
                for seg in re.findall(rf"{re.escape(fname)}:([0-9,\-]+)", ev):
                    for m in re.finditer(r"(\d+)-(\d+)", seg):
                        vs, ve = int(m.group(1)), int(m.group(2))
                        if not (le < vs - 10 or ls > ve + 10):
                            already_verified = True
                            break
                    if already_verified:
                        break
                if already_verified:
                    break
        if already_verified and matched_gap is None:
            continue

        unlocked_infs = []
        if matched_gap:
            gid = matched_gap["id"]
            unlocked_infs = [inf["id"] for inf in conditional_infs if gid in (inf.get("deps") or [])]

        hit_str = f"{len(entry['trials'])}/{n_trials}"
        if matched_gap:
            defect_candidates.append({
                "candidate_id": f"CAND-DEF-{d_idx:02d}",
                "candidate_type": "promote_existing_gap",
                "target_layer": str(matched_gap.get("layer") or "L2"),
                "domain": str(matched_gap.get("domain") or "ipc-authz"),
                "gap_node_id": matched_gap["id"],
                "unlocks_inference_ids": unlocked_infs,
                "hit_consistency": hit_str,
                "confidence": round(entry["max_confidence"], 2),
                "file": entry["file"],
                "lines": f"{ls}-{le}",
                "title": matched_gap.get("title") or "",
                "statement": matched_gap.get("statement") or "",
                "agent_finding_summary": entry["description"][:280],
                "code_snippet": entry["evidence_snippet"][:420],
                "evidence": f"{entry['file']}:{ls}-{le} (经 {hit_str} 轮审计源码证实)",
            })
        else:
            # Brand-new out-of-graph discovery (e.g. BleAdvertiser::StartAdvertising or VSyncConnectionStub::SET_NATIVE_DVSYNC_SWITCH!)
            if "vsync" in fname:
                dom_guess = "rs-vsync-de"
            elif "render_connection" in fname:
                dom_guess = "rs-render-conn"
            elif "service_connection" in fname:
                dom_guess = "rs-service-conn"
            elif "advertiser" in fname:
                dom_guess = "ble-advertiser"
            elif "socket" in fname:
                dom_guess = "socket"
            elif "hfp_hf" in fname:
                dom_guess = "hfp-hf"
            elif "hid_host" in fname:
                dom_guess = "hid-host"
            else:
                dom_guess = "ipc-authz"

            if dom_guess == "rs-vsync-de" and "F-GFX-VSYNC-01" in existing_by_id:
                sugg_deps = ["F-CORE-AUTHZ-01", "F-GFX-VSYNC-01"] if "F-CORE-AUTHZ-01" in existing_by_id else ["F-GFX-VSYNC-01"]
            elif dom_guess in ("rs-service-conn", "rs-render-conn") and "J-GFX-VER-01" in existing_by_id:
                sugg_deps = ["J-GFX-VER-01"]
            elif "J-AUTHZ-01" in existing_by_id:
                sugg_deps = ["J-AUTHZ-01"]
            elif "F-CORE-AUTHZ-01" in existing_by_id:
                sugg_deps = ["F-CORE-AUTHZ-01"]
            else:
                sugg_deps = []

            defect_candidates.append({
                "candidate_id": f"CAND-DEF-{d_idx:02d}",
                "candidate_type": "new_defect_node",
                "target_layer": "L2",
                "domain": dom_guess,
                "suggested_fact_id": f"F-NEW-{d_idx:02d}",
                "suggested_inference_id": f"J-NEW-{d_idx:02d}",
                "suggested_deps": sugg_deps,
                "hit_consistency": hit_str,
                "confidence": round(entry["max_confidence"], 2),
                "file": entry["file"],
                "lines": f"{ls}-{le}",
                "title": f"新发现缺陷：{fname}:{ls}-{le} 缺少跨应用权限或句柄归属校验",
                "statement": entry["description"][:220],
                "code_snippet": entry["evidence_snippet"][:420],
                "evidence": f"{entry['file']}:{ls}-{le} (图谱外推新发现, {hit_str} 轮命中)",
            })
        d_idx += 1

    # 2. Harvest refuted unverified hypotheses, SARIF suppressions & single-trial false-positive guard candidates
    gaps_raw = [
        {
            "trial": ev.trial_id,
            "unit_id": ev.unit_id,
            "target": ev.file or ev.unit_id,
            "text": ev.unresolved_reason or ev.description,
            "attack_class": ev.vuln_class,
        }
        for ev in events
        if ev.event_kind == "unresolved_gap"
    ]
    preconds_raw: list[dict[str, Any]] = []
    guard_candidates: list[dict[str, Any]] = []
    g_idx = 1

    # Harvest explicit triaged false positives / SARIF suppressions -> benign_guard candidates!
    for ev in events:
        if ev.event_kind == "validation_verdict" and ev.verdict in ("rejected", "false_positive"):
            fname = Path(ev.file).name if ev.file else (ev.unit_id or "module")
            ls, le = int(ev.line_start or 0), int(ev.line_end or ev.line_start or 0)
            g_dom = "rs-vsync-de" if "vsync" in fname else (
                "rs-render-conn" if "render_connection" in fname else (
                    "rs-service-conn" if "service_connection" in fname else (
                        "ble-advertiser" if "advertiser" in fname else (
                            "socket" if "socket" in fname else "ipc-authz"
                        )
                    )
                )
            )
            ev_loc = f"{ev.file}:{ls}-{le}" if (ev.file and ls > 0) else (ev.file or ev.unit_id)
            guard_candidates.append({
                "candidate_id": f"CAND-GRD-{g_idx:02d}",
                "candidate_type": "triaged_fp_to_benign_guard",
                "target_layer": "L2",
                "domain": g_dom,
                "suggested_guard_id": f"F-GUARD-{g_idx:02d}",
                "hit_consistency": f"外部工具已核验抑制 ({ev.source_tool})",
                "file": ev.file,
                "lines": f"{ls}-{le}" if ls > 0 else "",
                "title": f"已抑制误报转良性守卫：{fname}" + (f":{ls}-{le}" if ls > 0 else ""),
                "statement": (ev.description or ev.title)[:220],
                "code_snippet": (ev.code_snippet or "")[:360],
                "evidence": ev_loc,
            })
            g_idx += 1

    # Check if any unverified F-GAP-* was explicitly flagged as stale/refuted in gaps_observed!
    for nid, node in existing_by_id.items():
        if node.get("status") != "unverified":
            continue
        refuting_notes = [
            g["text"] for g in gaps_raw
            if nid.lower() in g["text"].lower() and any(w in g["text"].lower() for w in ("stale", "checks", "not null", "contradict", "rejects"))
        ]
        if refuting_notes:
            impacted_j = [inf["id"] for inf in conditional_infs if nid in (inf.get("deps") or [])]
            guard_candidates.append({
                "candidate_id": f"CAND-GRD-{g_idx:02d}",
                "candidate_type": "refuted_gap_to_benign_guard",
                "target_layer": str(node.get("layer") or "L2"),
                "domain": str(node.get("domain") or "ipc-authz"),
                "refuted_gap_id": nid,
                "impacted_inference_ids": impacted_j,
                "suggested_guard_id": nid.replace("F-GAP-", "F-GUARD-"),
                "title": f"良性守卫证伪：{nid} 对应路径已存在前置校验",
                "statement": refuting_notes[0][:220],
                "evidence": str(node.get("evidence") or ""),
            })
            g_idx += 1

    # Also capture low-consistency (1/K) false-positive candidates so human can click "Reject -> Benign Guard"
    if n_trials >= 2:
        for entry in grouped_findings.values():
            if len(entry["trials"]) == 1:
                fname = Path(entry["file"]).name
                ls, le = entry["line_start"], entry["line_end"]
                if "vsync" in fname:
                    g_dom = "rs-vsync-de"
                elif "render_connection" in fname:
                    g_dom = "rs-render-conn"
                elif "service_connection" in fname:
                    g_dom = "rs-service-conn"
                elif "advertiser" in fname:
                    g_dom = "ble-advertiser"
                elif "socket" in fname:
                    g_dom = "socket"
                else:
                    g_dom = "ipc-authz"
                guard_candidates.append({
                    "candidate_id": f"CAND-GRD-{g_idx:02d}",
                    "candidate_type": "low_stability_suspect_fp",
                    "target_layer": "L2",
                    "domain": g_dom,
                    "suggested_guard_id": f"F-GUARD-{g_idx:02d}",
                    "hit_consistency": f"1/{n_trials} (高度疑似假阳性或边界争议)",
                    "file": entry["file"],
                    "lines": f"{ls}-{le}",
                    "title": f"低稳定性可疑候选（仅 1/{n_trials} 轮报出）：{fname}:{ls}-{le}",
                    "statement": entry["description"][:220],
                    "code_snippet": entry["evidence_snippet"][:360],
                    "evidence": f"{entry['file']}:{ls}-{le}",
                })
                g_idx += 1

    # 3. High-fan-in unanswered questions
    repo_scope = str(graph_yaml_path or src)
    question_candidates = mine_unresolved_questions(
        gaps_raw, preconds_raw, set(existing_by_id.keys()), repo_scope=repo_scope
    )

    patch = {
        "patch_version": 2,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "source_run": str(src),
        "target_graph": str(Path(graph_yaml_path).resolve()) if graph_yaml_path else "",
        "review_required": True,
        "epistemic_isolation_notice": (
            "本文件为物理隔离的候选补丁（Staging Patch），尚未修改任何主图谱 verified 节点。"
            "请在 rgraph-workbench.html 可视化签批台或通过 rgraph apply-review 人工审核签批。"
        ),
        "summary_counts": {
            "question_candidates": len(question_candidates),
            "defect_candidates": len(defect_candidates),
            "guard_candidates": len(guard_candidates),
        },
        "question_candidates": question_candidates,
        "defect_candidates": defect_candidates,
        "guard_candidates": guard_candidates,
    }

    staging_summary: dict[str, Any] | None = None
    if sqlite_db_path and Path(sqlite_db_path).exists():
        from .sqlite_store import SQLiteGraphStore

        db = SQLiteGraphStore(sqlite_db_path)
        staging_summary = db.upsert_staging_patch(repo_id, patch, ttl_days=ttl_days)
        # Re-export ONLY active deduplicated `pending` candidates so patch YAML has zero stale residue!
        active_q = db.list_staging_candidates(repo_id, states=("pending",), bucket="question")
        active_d = db.list_staging_candidates(repo_id, states=("pending",), bucket="defect")
        active_g = db.list_staging_candidates(repo_id, states=("pending",), bucket="guard")
        for lst in (active_q, active_d, active_g):
            for item in lst:
                item.pop("_bucket", None)
                item.pop("bucket", None)
        patch["question_candidates"] = active_q
        patch["defect_candidates"] = active_d
        patch["guard_candidates"] = active_g
        patch["summary_counts"] = {
            "question_candidates": len(active_q),
            "defect_candidates": len(active_d),
            "guard_candidates": len(active_g),
        }

    out = Path(output_patch_yaml)
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(yaml.safe_dump(patch, allow_unicode=True, sort_keys=False), encoding="utf-8")
    ret: dict[str, Any] = {
        "input_format": detected_fmt,
        "events_ingested": len(events),
        "output_patch": str(out),
        **patch["summary_counts"],
    }
    if staging_summary is not None:
        ret["staging_db"] = staging_summary
    return ret


distill_audit_events = distill_ab_results
