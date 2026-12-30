"""Human-in-the-Loop (HITL) review application engine for layered Reasoning Graphs.

Safely applies human sign-off decisions (Approve, Reject-as-Benign-Guard, Edit/Narrow,
Answer-Question, Discard) from the Visual Workbench or CLI to the target L0/L1/L2 YAML
files, validates the merged graph with ``rg_validate`` (rolling back on any schema error),
recompiles ``rgraph.sqlite3``, and appends an immutable entry to ``review_audit_log``.
"""

from __future__ import annotations

import copy
import json
import tempfile
import time
from pathlib import Path
from typing import Any

import yaml

from .skill_bridge import DEFAULT_SKILL_ROOT, validate_yaml
from .sqlite_store import SQLiteGraphStore, compute_candidate_fingerprint
from .store import load_layered_graph


def _clean_text(s: str) -> str:
    """Prevent accidental C++ `->` or backticks in human-typed statements from tripping rg_audit."""
    return s.replace("->", " 指向 ").replace("`", "").strip()


def _resolve_layer_files(root_yaml: Path) -> dict[str, Path]:
    _, chain = load_layered_graph(root_yaml)
    mapping: dict[str, Path] = {}
    for item in chain:
        mapping[str(item["layer"])] = Path(item["path"])
    mapping.setdefault("L2", root_yaml.resolve())
    return mapping


def apply_review_decisions(
    *,
    root_yaml_path: str | Path,
    patch_yaml_path: str | Path | None = None,
    decisions: list[dict[str, Any]],
    sqlite_db_path: str | Path | None = None,
    routes_path: str | Path | None = None,
    repo_root: str | Path | None = None,
    repo_id: str | None = None,
    reviewer: str = "human",
    skill_root: Path = DEFAULT_SKILL_ROOT,
) -> dict[str, Any]:
    """Apply human review decisions transactionally across L0/L1/L2 YAMLs + SQLite staging state machine."""
    root_yaml = Path(root_yaml_path).resolve()
    patch_path = Path(patch_yaml_path).resolve() if patch_yaml_path else None
    patch = (
        yaml.safe_load(patch_path.read_text(encoding="utf-8")) or {}
        if patch_path and patch_path.exists()
        else {}
    )

    db: SQLiteGraphStore | None = SQLiteGraphStore(sqlite_db_path) if sqlite_db_path else None
    eff_repo_id = repo_id
    if db is not None and not eff_repo_id:
        repos = db.list_repo_ids()
        eff_repo_id = repos[0] if repos else "ohos-bluetooth"
    eff_repo_id = eff_repo_id or "ohos-bluetooth"

    # Ensure patch candidates are registered in SQLite staging_candidates so sign-off transitions them!
    if db is not None and patch:
        db.upsert_staging_patch(eff_repo_id, patch)

    all_cands: dict[str, dict[str, Any]] = {}
    if db is not None:
        for c in db.list_staging_candidates(eff_repo_id, states=("pending", "expired", "applied", "discarded")):
            if c.get("candidate_id"):
                all_cands[str(c["candidate_id"])] = c
    for key in ("invariant_candidates", "question_candidates", "defect_candidates", "guard_candidates"):
        for c in patch.get(key) or []:
            if isinstance(c, dict) and c.get("candidate_id"):
                all_cands.setdefault(str(c["candidate_id"]), c)

    layer_files = _resolve_layer_files(root_yaml)
    originals: dict[Path, str] = {p: p.read_text(encoding="utf-8") for p in set(layer_files.values())}
    docs: dict[Path, dict[str, Any]] = {
        p: yaml.safe_load(txt) or {} for p, txt in originals.items()
    }

    today = time.strftime("%Y-%m-%d")
    applied_records: list[dict[str, Any]] = []

    def _find_node_across_docs(nid: str) -> tuple[Path | None, dict[str, Any] | None]:
        for p, doc in docs.items():
            for n in doc.get("nodes") or []:
                if isinstance(n, dict) and n.get("id") == nid:
                    return p, n
        return None, None

    def _upsert_node(target_layer: str, node_obj: dict[str, Any]) -> Path:
        p = layer_files.get(target_layer) or layer_files["L2"]
        doc = docs[p]
        nodes = doc.setdefault("nodes", [])
        for idx, existing in enumerate(nodes):
            if isinstance(existing, dict) and existing.get("id") == node_obj["id"]:
                nodes[idx] = node_obj
                return p
        nodes.append(node_obj)
        return p

    merged_now, _ = load_layered_graph(root_yaml)
    merged_by_id = {n["id"]: copy.deepcopy(n) for n in merged_now.get("nodes") or []}

    for dec in decisions:
        cid = str(dec.get("candidate_id") or "")
        action = str(dec.get("action") or "defer").strip().lower()
        if not cid or action in ("defer", "skip", "pending", ""):
            continue
        cand = all_cands.get(cid)
        if not cand:
            continue

        target_layer = str(dec.get("target_layer") or cand.get("target_layer") or "L2")
        domain = str(dec.get("domain") or cand.get("domain") or "ipc-authz")
        title = _clean_text(str(dec.get("title") or cand.get("title") or ""))
        stmt = _clean_text(str(dec.get("statement") or cand.get("statement") or ""))
        note = _clean_text(str(dec.get("note") or ""))
        evidence = str(dec.get("evidence") or cand.get("evidence") or "人工审核签批")
        ctype = str(cand.get("candidate_type") or "")
        resulting_id: str | None = None

        if action == "discard":
            applied_records.append({
                "candidate_id": cid,
                "fingerprint": cand.get("fingerprint") or compute_candidate_fingerprint(cand),
                "action": "discard",
                "resulting_node_id": None,
                "target_layer": target_layer,
                "note": note or "人工忽略丢弃",
            })
            continue

        if action == "approve":
            if ctype == "promote_existing_gap":
                gid = str(cand["gap_node_id"])
                _, gnode = _find_node_across_docs(gid)
                if gnode is not None:
                    gnode["provenance"] = "code-mechanism"
                    gnode["status"] = "verified"
                    gnode["basis"] = "stated"
                    if title:
                        gnode["title"] = title
                    if stmt:
                        gnode["statement"] = stmt
                    gnode["evidence"] = evidence
                    merged_by_id[gid] = copy.deepcopy(gnode)
                    resulting_id = gid

                    # Check if unlocked conditional inferences now have 100% verified premises!
                    for jid in cand.get("unlocks_inference_ids") or []:
                        _, jnode = _find_node_across_docs(str(jid))
                        if jnode is not None and jnode.get("status") == "conditional":
                            deps = jnode.get("deps") or []
                            if all(merged_by_id.get(d, {}).get("status") == "verified" for d in deps):
                                jnode["status"] = "verified"
                                jnode["basis"] = "stated"
                                merged_by_id[str(jid)] = copy.deepcopy(jnode)

            elif ctype == "new_defect_node":
                fid = str(dec.get("node_id") or cand.get("suggested_fact_id") or f"F-REV-{len(merged_by_id)+1}")
                new_fact = {
                    "id": fid,
                    "domain": domain,
                    "kind": "fact",
                    "provenance": "code-mechanism",
                    "title": title or f"人工确认代码事实 {fid}",
                    "statement": stmt,
                    "deps": [],
                    "status": "verified",
                    "basis": "stated",
                    "evidence": evidence,
                }
                _upsert_node(target_layer, new_fact)
                merged_by_id[fid] = new_fact
                resulting_id = fid

            elif ctype == "unresolved_question":
                qid = str(dec.get("node_id") or cand.get("suggested_node_id") or "Q-REV-01")
                q_node = {
                    "id": qid,
                    "domain": domain,
                    "kind": "question",
                    "title": title,
                    "statement": stmt,
                    "deps": [],
                    "status": "open",
                    "evidence": evidence,
                }
                _upsert_node(target_layer, q_node)
                merged_by_id[qid] = q_node
                resulting_id = qid

            elif ctype == "mined_l2_invariant":
                for sup in cand.get("supporting_nodes") or []:
                    if isinstance(sup, dict) and sup.get("id"):
                        sup_copy = copy.deepcopy(sup)
                        _upsert_node(target_layer, sup_copy)
                        merged_by_id[str(sup_copy["id"])] = sup_copy
                jid = str(
                    dec.get("node_id")
                    or cand.get("suggested_invariant_id")
                    or f"J-INV-{len(merged_by_id) + 1:02d}"
                )
                valid_deps = [str(d) for d in (cand.get("deps") or []) if str(d) in merged_by_id]
                if not valid_deps and "F-CORE-AUTHZ-01" in merged_by_id:
                    valid_deps = ["F-CORE-AUTHZ-01"]
                inv_node = {
                    "id": jid,
                    "domain": domain,
                    "kind": "inference",
                    "derivation": "defeasible",
                    "title": title or f"本仓归纳业务不变量 {jid}",
                    "statement": stmt,
                    "deps": valid_deps,
                    "status": "verified",
                    "basis": "computation",
                    "evidence": evidence,
                }
                _upsert_node(target_layer, inv_node)
                merged_by_id[jid] = inv_node
                resulting_id = jid

        elif action == "reject_as_guard":
            guard_id = str(
                dec.get("node_id")
                or cand.get("suggested_guard_id")
                or f"F-GUARD-{len(merged_by_id)+1:02d}"
            )
            guard_stmt = _clean_text(str(dec.get("guard_statement") or note or stmt))
            guard_title = _clean_text(str(dec.get("guard_title") or title or f"人工确认良性防御守卫 {guard_id}"))
            guard_node = {
                "id": guard_id,
                "domain": domain,
                "kind": "fact",
                "provenance": "code-mechanism",
                "role": "benign_guard",
                "title": guard_title,
                "statement": guard_stmt,
                "deps": [],
                "status": "verified",
                "basis": "stated",
                "evidence": evidence,
            }
            _upsert_node(target_layer, guard_node)
            merged_by_id[guard_id] = guard_node
            resulting_id = guard_id

            # If rejecting a refuted F-GAP-*, retract that F-GAP-* and its conditional J-* cleanly!
            refuted_gid = cand.get("refuted_gap_id") or cand.get("gap_node_id")
            if refuted_gid:
                _, gnode = _find_node_across_docs(str(refuted_gid))
                if gnode is not None:
                    gnode["status"] = "retracted"
                    gnode["retracted_by"] = guard_id
                for jid in (cand.get("impacted_inference_ids") or cand.get("unlocks_inference_ids") or []):
                    _, jnode = _find_node_across_docs(str(jid))
                    if jnode is not None:
                        jnode["status"] = "retracted"
                        jnode["retracted_by"] = guard_id

        elif action == "answer_question":
            ans_stmt = _clean_text(str(dec.get("answer_statement") or note or stmt))
            fid = str(
                dec.get("node_id")
                or cand.get("suggested_answer_fact_id")
                or f"F-ANS-{len(merged_by_id)+1:02d}"
            )
            ans_fact: dict[str, Any] = {
                "id": fid,
                "domain": domain,
                "kind": "fact",
                "provenance": "code-mechanism",
                "title": title,
                "statement": ans_stmt,
                "deps": [],
                "status": "verified",
                "basis": "stated",
                "evidence": evidence,
            }
            if dec.get("is_benign_guard"):
                ans_fact["role"] = "benign_guard"
            _upsert_node(target_layer, ans_fact)
            merged_by_id[fid] = ans_fact
            resulting_id = fid

            qid = cand.get("suggested_node_id")
            if qid:
                _, qnode = _find_node_across_docs(str(qid))
                if qnode is not None and qnode.get("kind") == "question":
                    qnode["status"] = "answered"
                    qnode["answered_by"] = fid

        applied_records.append({
            "candidate_id": cid,
            "fingerprint": cand.get("fingerprint") or compute_candidate_fingerprint(cand),
            "action": action,
            "resulting_node_id": resulting_id,
            "target_layer": target_layer,
            "note": note or stmt[:120],
        })

    if not applied_records:
        return {"applied": 0, "records": []}

    # Add changelog entry to modified layer files, write, and validate transactionally!
    try:
        for p, doc in docs.items():
            new_txt = yaml.safe_dump(doc, allow_unicode=True, sort_keys=False)
            if new_txt != originals[p]:
                cl = doc.setdefault("changelog", [])
                cl.insert(0, {
                    "date": today,
                    "change": f"人工审核签批合入 ({reviewer}): 更新 {len(applied_records)} 项候选知识节点。",
                })
                p.write_text(yaml.safe_dump(doc, allow_unicode=True, sort_keys=False), encoding="utf-8")

        # Validate merged layered graph via temporary flattened YAML against rg_validate
        merged_check, _ = load_layered_graph(root_yaml, strip_layer_meta=True)
        with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as tf:
            yaml.safe_dump(merged_check, tf, allow_unicode=True, sort_keys=False)
            tmp_check_path = Path(tf.name)
        try:
            errs = validate_yaml(tmp_check_path, skill_root=skill_root)
        finally:
            tmp_check_path.unlink(missing_ok=True)

        if errs:
            raise ValueError("签批后图谱结构校验未通过，已自动回滚: " + "; ".join(errs))
    except Exception:
        # Roll back all YAML files cleanly!
        for p, orig_txt in originals.items():
            p.write_text(orig_txt, encoding="utf-8")
        raise

    compile_info = None
    resolved_in_staging = 0
    inferred_repo_root = Path(repo_root) if repo_root else None
    lock_sidecar = root_yaml.parent / "anchors.lock.json"
    if inferred_repo_root is None and lock_sidecar.exists():
        try:
            prev_lock = json.loads(lock_sidecar.read_text(encoding="utf-8"))
            if prev_lock.get("repo_root") and Path(prev_lock["repo_root"]).exists():
                inferred_repo_root = Path(prev_lock["repo_root"])
        except Exception:  # noqa: BLE001
            inferred_repo_root = None

    if inferred_repo_root and inferred_repo_root.exists():
        from .drift import build_anchor_locks

        refreshed_lock = build_anchor_locks(root_yaml, inferred_repo_root)
        lock_sidecar.write_text(json.dumps(refreshed_lock, ensure_ascii=False, indent=2), encoding="utf-8")

    if db is not None:
        compile_info = db.compile_from_yaml(
            eff_repo_id,
            root_yaml,
            routes_path,
            repo_root=inferred_repo_root,
        )
        resolved_in_staging = db.resolve_staging_candidates(
            eff_repo_id,
            applied_records,
            reviewer=reviewer,
        )
        patch_src_name = patch_path.name if patch_path else "sqlite_staging"
        for rec in applied_records:
            db.record_review_log(
                repo_id=eff_repo_id,
                patch_source=patch_src_name,
                candidate_id=rec["candidate_id"],
                action=rec["action"],
                resulting_node_id=rec["resulting_node_id"],
                target_layer=rec["target_layer"],
                reviewer=reviewer,
                note=rec["note"],
            )

    # Also mark/prune signed-off candidates in patch_path if present so offline YAML stays in sync!
    if patch_path and patch_path.exists() and patch:
        resolved_ids = {rec["candidate_id"]: rec for rec in applied_records}
        archived_list = list(patch.get("resolved_archive") or [])
        for key in ("invariant_candidates", "question_candidates", "defect_candidates", "guard_candidates"):
            kept = []
            for c in patch.get(key) or []:
                cid = str(c.get("candidate_id") or "")
                if cid in resolved_ids:
                    rinfo = resolved_ids[cid]
                    archived_list.append({
                        **c,
                        "state": "discarded" if rinfo["action"] == "discard" else "applied",
                        "resolved_action": rinfo["action"],
                        "resolved_node_id": rinfo["resulting_node_id"],
                        "resolved_by": reviewer,
                        "resolved_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
                    })
                else:
                    kept.append(c)
            patch[key] = kept
        patch["summary_counts"] = {
            "question_candidates": len(patch.get("question_candidates") or []),
            "defect_candidates": len(patch.get("defect_candidates") or []),
            "guard_candidates": len(patch.get("guard_candidates") or []),
        }
        patch["resolved_archive"] = archived_list
        patch_path.write_text(yaml.safe_dump(patch, allow_unicode=True, sort_keys=False), encoding="utf-8")

    try:
        from .miner import sync_kanban_snapshot

        sync_kanban_snapshot(
            l2_yaml_path=root_yaml,
            sqlite_db_path=Path(sqlite_db_path) if sqlite_db_path else None,
            patch_yaml_path=patch_path,
            phase_label=f"人工签批已合入 ({len(applied_records)} 项 · reviewer={reviewer})",
        )
    except Exception:  # noqa: BLE001
        pass

    return {
        "applied": len(applied_records),
        "staging_transitioned": resolved_in_staging,
        "records": applied_records,
        "sqlite": compile_info,
    }
