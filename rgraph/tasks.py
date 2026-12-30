"""Export unverified/conditional deductive assertions to structured HuntTask JSONL."""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Iterable

from .drift import RepoFileIndex, parse_evidence_anchors
from .store import GraphStore

DOMAIN_TO_ATTACK_CLASS: dict[str, str] = {
    "ipc-authz": "authz_handle_ownership",
    "api-authz": "authz_handle_ownership",
    "core-authz": "authz_handle_ownership",
    "mac-privacy": "privacy_address_mapping",
    "lifecycle-core": "lifecycle_cleanup_leak",
    "state-thread-ctx": "async_state_context_misuse",
    "parcel-quota": "ipc_parcel_quota_bound",
}

_FILE_PATH_RE = re.compile(
    r"([A-Za-z0-9_./\-]+\.(?:cpp|c|cc|cxx|h|hpp|inl|java|kt|go|py|rs|ts|tsx|js|rb|php|cs|swift))"
)


def _slugify(value: str, max_len: int = 48) -> str:
    slug = re.sub(r"[^a-z0-9_-]+", "_", value.lower()).strip("_")
    slug = re.sub(r"_+", "_", slug)
    return slug[:max_len].rstrip("_") or "logic_task"


def _extract_files(
    node: dict[str, Any],
    premise_chain: list[dict[str, Any]],
    file_idx: RepoFileIndex | None = None,
) -> list[str]:
    files: list[str] = []
    for raw in node.get("target_files") or []:
        s = str(raw).strip()
        if s and s not in files:
            files.append(s)

    for src in [node, *reversed(premise_chain)]:
        ev = str(src.get("evidence") or "")
        for anc in parse_evidence_anchors(ev):
            p = anc["raw_path"]
            resolved = file_idx.resolve(p) if file_idx is not None else p
            cand = resolved or p
            if cand and not cand.endswith(".json") and cand not in files:
                files.append(cand)
        for m in _FILE_PATH_RE.finditer(ev):
            p = m.group(1).lstrip("./")
            resolved = file_idx.resolve(p) if file_idx is not None else p
            cand = resolved or p
            if cand and cand not in files:
                files.append(cand)
        if len(files) >= 4 and src is node:
            break
    return files[:6]


def _resolve_attack_class(node: dict[str, Any], premise_chain: list[dict[str, Any]]) -> str:
    if node.get("attack_class"):
        return str(node["attack_class"])
    dom = str(node.get("domain") or "")
    if dom in DOMAIN_TO_ATTACK_CLASS:
        return DOMAIN_TO_ATTACK_CLASS[dom]
    # Check upstream premise domains to inherit category (e.g., gatt-server -> ipc-authz / mac-privacy)
    for p in reversed(premise_chain):
        pdom = str(p.get("domain") or "")
        if pdom in DOMAIN_TO_ATTACK_CLASS:
            return DOMAIN_TO_ATTACK_CLASS[pdom]
    return "domain_invariant_violation"


def export_hunt_tasks(
    store: GraphStore,
    repo_id: str,
    *,
    domains: Iterable[str] | None = None,
    repo_root: str | Path | None = None,
    default_priority: int = 2,
) -> list[dict[str, Any]]:
    """Convert unverified/conditional inference assertions into HuntTask dicts.

    Conforms strictly to hunt_task.schema.json:
    required = [task_id, attack_class, scope_hint, target_files, rationale, priority],
    additionalProperties = false (allowing optional source / parent_task_id).
    """
    root_path = Path(repo_root) if repo_root else None
    file_idx = RepoFileIndex(root_path) if (root_path and root_path.exists()) else None
    assertions = store.list_unverified_assertions(repo_id, domains=domains)
    tasks: list[dict[str, Any]] = []
    seen_ids: set[str] = set()

    for idx, item in enumerate(assertions, 1):
        node = item["node"]
        premises = item["premise_chain"]
        nid = str(node["id"])
        dom = str(node.get("domain") or "domain")
        base_id = f"rg_{_slugify(nid, 24)}_{_slugify(dom, 24)}"
        task_id = base_id[:64]
        if task_id in seen_ids:
            suffix = f"_{idx}"
            task_id = f"{base_id[:64 - len(suffix)]}{suffix}"
        seen_ids.add(task_id)

        files = _extract_files(node, premises, file_idx=file_idx)
        if root_path is not None:
            verified_files = [f for f in files if (root_path / f).exists()]
            if verified_files:
                files = verified_files
        if not files:
            continue

        attack_class = _resolve_attack_class(node, premises)
        title = (node.get("title") or "").strip()
        stmt = (node.get("statement") or "").strip()
        ev = (node.get("evidence") or "").strip()

        premise_summaries = []
        for p in premises[-3:]:
            ptitle = (p.get("title") or p.get("statement") or "")[:90]
            premise_summaries.append(f"[{p['id']}] {ptitle}")

        scope_hint = (
            f"[{nid} | domain={dom}] Target files: {', '.join(files)}. "
            f"Verify invariant assertion: {stmt}"
        )
        if ev:
            scope_hint += f" (Code anchor: {ev})"

        rationale_parts = []
        if title:
            rationale_parts.append(f"Domain reasoning assertion {nid} ({title}).")
        else:
            rationale_parts.append(f"Domain reasoning assertion {nid}.")
        if premise_summaries:
            rationale_parts.append("Derived from upstream premises: " + "; ".join(premise_summaries) + ".")
        rationale = " ".join(rationale_parts)

        prio = int(node.get("priority", default_priority))
        prio = max(1, min(5, prio))

        tasks.append({
            "task_id": task_id,
            "attack_class": attack_class,
            "scope_hint": scope_hint[:1800],
            "target_files": files,
            "rationale": rationale[:1800],
            "priority": prio,
        })

    return tasks


def write_hunt_tasks_jsonl(tasks: Iterable[dict[str, Any]], output_path: str | Path) -> int:
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    count = 0
    with out.open("w", encoding="utf-8") as fh:
        for t in tasks:
            fh.write(json.dumps(t, ensure_ascii=False) + "\n")
            count += 1
    return count
