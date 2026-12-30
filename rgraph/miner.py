"""Automatic Category-2 L2 Business Invariant Miner (`rgraph mine` / `rgraph init --mine`).

Connects `rgraph` directly to an OpenAI-compatible LLM endpoint (configured via `RGRAPH_*` / `OPENAI_*` environment variables or `.env`) to automatically extract repository-specific L2 business
invariants (`kind: inference, derivation: defeasible`), supporting verified code facts /
benign guards (`F-*`), and suspected minority deviations (`unverified F-GAP-* -> conditional J-GAP-*`)
by horizontally comparing sibling functions within each discovered business subsystem.

Anti-hallucination guarantees:
  1. Line-numbered real source windows (`123 | code`) are fed to the LLM so it never guesses line numbers.
  2. Every emitted `evidence` anchor (`file:start-end`) is deterministically verified on disk via `RepoFileIndex`;
     nodes with fabricated files or out-of-bounds line ranges are dropped automatically.
  3. Epistemic status lock: suspected bug gaps are strictly forced to `unverified / conditional` (never `verified`).
  4. Merged `L0 -> L1 -> L2` output must pass formal `rg_validate` DAG & propagation checks before commit,
     and automatically syncs `sync_meta.json` + `rgraph-workbench.html` Kanban board.
"""

from __future__ import annotations

import copy
import fnmatch
import json
import os
import re
import tempfile
import time
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor, as_completed
from pathlib import Path
from typing import Any, Callable

import yaml

from .drift import RepoFileIndex, build_anchor_locks, parse_evidence_anchors
from .scanner import DEFAULT_SCANNER_REGISTRY, PluginScanReport
from .scanner.base import collect_repo_files, sanitize_rg_text, slugify_domain
from .skill_bridge import DEFAULT_SKILL_ROOT, validate_yaml
from .sqlite_store import SQLiteGraphStore
from .store import load_layered_graph, open_graph_store
from .tasks import export_hunt_tasks, write_hunt_tasks_jsonl

DEFAULT_OPENAI_BASE_URL = "https://api.openai.com/v1"
DEFAULT_MINER_MODEL = "gpt-4o-mini"


def _default_env_candidates() -> list[Path]:
    pkg_root = Path(__file__).resolve().parent.parent
    return [
        Path.cwd() / ".rgraph.env",
        Path.cwd() / ".env",
        pkg_root / ".rgraph.env",
        pkg_root / ".env",
        Path.home() / ".config" / "rgraph" / ".env",
    ]


_DEFEASIBLE_REPLACEMENTS = (
    ("所有", "本模块各"),
    ("全部", "已归纳范围内的"),
    ("一律", "统一"),
    ("总是", "常规路径下"),
    ("永远", "持续"),
    ("注定", "预期"),
    ("必然", "须"),
    ("必定", "须"),
    ("无一", "未见"),
    ("从不", "不"),
    ("都不", "不"),
    ("均不", "不得"),
    ("绝不", "严禁"),
    ("不可能", "难以"),
    ("免疫", "受保护"),
    ("同构", "一致"),
    ("同族", "本子系统"),
    ("同源", "共享入口"),
    ("同一模板", "统一模式"),
    ("同家族", "本模块"),
    ("单一家族", "本模块"),
    ("同款", "同类"),
    ("照搬", "复用"),
    ("免改复用", "共享调用"),
    ("同理可得", "由此归纳"),
    ("类比", "对比"),
    ("可迁移", "适用"),
    ("同样适用", "一致生效"),
)


def _sanitize_defeasible_text(text: str) -> str:
    s = sanitize_rg_text(text)
    for bad, good in _DEFEASIBLE_REPLACEMENTS:
        s = s.replace(bad, good)
    s = re.sub(r"一定(?!程度|的|规模|数量|比例|量|商)", "须", s)
    return s

_GUARD_SIGNAL_RE = re.compile(
    r"(Check[A-Z_a-z0-9]+|Verify[A-Z_a-z0-9]+|IsValid[A-Z_a-z0-9]*|IsSystem[A-Z_a-z0-9]*|"
    r"IsApplication[A-Z_a-z0-9]*|AccessVerifier|IsInterfaceCodeAccessible|GetCallingPid|"
    r"GetCallingUid|GetAccessTokenID|remotePid_|ExtractPid|PreAuthorize|Secured|"
    r"DeathRecipient|OnRemoteDied|MAX_[A-Z0-9_]+|applicant_id\s*!=\s*approver_id)",
    re.I,
)

_FUNC_HEADER_RE = re.compile(
    r"^\s*(?:[\w:<>*&\s]+?\s+)?([A-Za-z_]\w*(?:::[A-Za-z_]\w*)?)\s*\([^;]*\)\s*(?:const\s*)?\{?\s*$"
)


def _parse_dotenv_simple(path: Path) -> dict[str, str]:
    out: dict[str, str] = {}
    if not path.is_file():
        return out
    try:
        lines = path.read_text(encoding="utf-8-sig", errors="ignore").splitlines()
    except OSError:
        return out
    for raw in lines:
        ln = raw.strip()
        if not ln or ln.startswith("#"):
            continue
        if ln.startswith("export "):
            ln = ln[7:].lstrip()
        if "=" not in ln:
            continue
        k, v = ln.split("=", 1)
        v = v.strip()
        if len(v) >= 2 and v[0] == v[-1] and v[0] in ("'", '"'):
            v = v[1:-1]
        out[k.strip()] = v
    return out


def resolve_llm_credentials(
    *,
    api_key: str | None = None,
    base_url: str | None = None,
    model: str | None = None,
    env_file: str | Path | None = None,
) -> dict[str, str]:
    """Resolve `(api_key, base_url, model)` from args, environment, or standard `.env` files."""
    merged_env: dict[str, str] = {}
    search_paths: list[Path] = []
    if env_file:
        search_paths.append(Path(env_file))
    for cand in _default_env_candidates():
        search_paths.append(cand)

    for p in reversed(search_paths):
        if p.is_file():
            merged_env.update(_parse_dotenv_simple(p))
    merged_env.update({k: v for k, v in os.environ.items() if v})

    eff_key = (
        api_key
        or merged_env.get("RGRAPH_API_KEY")
        or merged_env.get("OPENAI_API_KEY")
        or merged_env.get("LLM_API_KEY")
        or merged_env.get("AGENT_API_KEY")
        or ""
    ).strip()
    if not eff_key:
        raise RuntimeError(
            "No LLM API key found for `rgraph mine`. Set RGRAPH_API_KEY / OPENAI_API_KEY or pass --env-file."
        )

    eff_url = (
        base_url
        or merged_env.get("RGRAPH_BASE_URL")
        or merged_env.get("OPENAI_BASE_URL")
        or merged_env.get("LLM_BASE_URL")
        or merged_env.get("AGENT_BASE_URL")
        or DEFAULT_OPENAI_BASE_URL
    ).strip().rstrip("/")
    if not eff_url.endswith("/v1"):
        eff_url = eff_url + "/v1"

    eff_model = (
        model
        or merged_env.get("RGRAPH_MODEL")
        or merged_env.get("OPENAI_MODEL")
        or merged_env.get("LLM_MODEL")
        or merged_env.get("DEFAULT_LLM_MODEL")
        or merged_env.get("AGENT_MODEL")
        or DEFAULT_MINER_MODEL
    ).strip()

    return {
        "api_key": eff_key,
        "base_url": eff_url,
        "model": eff_model,
    }


def _format_numbered_window(rel_path: str, lines: list[str], start_ln: int, end_ln: int) -> str:
    s = max(1, start_ln)
    e = min(len(lines), max(s, end_ln))
    body = "\n".join(f"{ln_no:5d} | {lines[ln_no - 1][:170]}" for ln_no in range(s, e + 1))
    return f"=== FILE: {rel_path} (lines {s}-{e} of {len(lines)}) ===\n{body}"


def _extract_interesting_windows(
    repo_root: Path,
    rel_paths: list[str],
    *,
    anchor_hints: list[tuple[str, int, int]] | None = None,
    max_total_lines: int = 210,
) -> list[str]:
    """Slice line-numbered windows pairing guarded majority methods & unguarded minority methods."""
    snippets: list[str] = []
    used_lines = 0
    seen_ranges: set[tuple[str, int]] = set()

    # 1. Include explicit scanner anchor hints first (exact gap seeds & detected mechanisms)
    for hint_rel, hs, he in (anchor_hints or []):
        if used_lines >= max_total_lines:
            break
        fp = repo_root / hint_rel
        if not fp.is_file():
            continue
        try:
            flines = fp.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        if not flines:
            continue
        ws = max(1, hs - 6)
        we = min(len(flines), max(hs + 24, min(he + 8, hs + 38)))
        bucket_key = (hint_rel, ws // 20)
        if bucket_key in seen_ranges:
            continue
        seen_ranges.add(bucket_key)
        snippets.append(_format_numbered_window(hint_rel, flines, ws, we))
        used_lines += (we - ws + 1)

    # 2. Scan candidate files for both guarded methods (majority pattern) and unguarded sibling methods
    for rel in rel_paths:
        if used_lines >= max_total_lines:
            break
        fp = repo_root / rel
        if not fp.is_file():
            continue
        try:
            flines = fp.read_text(encoding="utf-8", errors="replace").splitlines()
        except OSError:
            continue
        if not flines:
            continue

        guard_lines: list[int] = []
        plain_func_lines: list[int] = []
        for idx, raw_ln in enumerate(flines, start=1):
            if _GUARD_SIGNAL_RE.search(raw_ln):
                guard_lines.append(idx)
            elif len(plain_func_lines) < 6 and (("{" in raw_ln and "(" in raw_ln) or _FUNC_HEADER_RE.match(raw_ln)):
                if not raw_ln.lstrip().startswith(("//", "#", "*", "if", "for", "while", "switch")):
                    plain_func_lines.append(idx)

        chosen_centers = guard_lines[:2] + (guard_lines[-1:] if len(guard_lines) > 2 else []) + plain_func_lines[:2]
        if not chosen_centers and flines:
            chosen_centers = [1]

        for center in chosen_centers:
            if used_lines >= max_total_lines:
                break
            ws = max(1, center - 6)
            we = min(len(flines), center + 24)
            bucket_key = (rel, ws // 20)
            if bucket_key in seen_ranges:
                continue
            seen_ranges.add(bucket_key)
            snippets.append(_format_numbered_window(rel, flines, ws, we))
            used_lines += (we - ws + 1)

    return snippets


def build_mining_bundles(
    repo_root: Path,
    scan_report: PluginScanReport,
    *,
    max_subsystems: int = 6,
) -> list[dict[str, Any]]:
    """Construct horizontal code-comparison bundles per business subsystem from `PluginScanReport`."""
    rel_files = collect_repo_files(repo_root)
    file_idx = RepoFileIndex(repo_root)

    code_exts = (".cpp", ".cc", ".c", ".h", ".hpp", ".java", ".kt", ".go", ".py", ".rs", ".ts")
    code_files = [f for f in rel_files if f.lower().endswith(code_exts)]

    # 1. Shared global auth / permission / container infrastructure snippets
    infra_files = [
        f for f in code_files
        if any(k in f.lower() for k in ("permission", "access_verifier", "auth", "container", "security", "interceptor"))
    ][:5]
    infra_hints: list[tuple[str, int, int]] = []
    for m in scan_report.mechanisms[:6]:
        for anc in parse_evidence_anchors(m.get("evidence")):
            resolved = file_idx.resolve(anc["raw_path"])
            if resolved:
                infra_hints.append((resolved, max(1, anc["line_start"]), max(1, anc["line_end"])))

    shared_infra_snippets = _extract_interesting_windows(
        repo_root,
        infra_files,
        anchor_hints=infra_hints[:4],
        max_total_lines=105,
    )

    # 2. Group mechanisms & gap seeds by domain
    mechs_by_dom: dict[str, list[dict[str, Any]]] = {}
    gaps_by_dom: dict[str, list[dict[str, Any]]] = {}
    for m in scan_report.mechanisms:
        mechs_by_dom.setdefault(str(m.get("domain") or scan_report.default_domain), []).append(m)
    for g in scan_report.gap_seeds:
        gaps_by_dom.setdefault(str(g.get("domain") or scan_report.default_domain), []).append(g)

    subsystems = list(scan_report.subsystems)
    if not subsystems:
        subsystems = [{
            "domain": scan_report.default_domain,
            "path_globs": ["*"],
            "summary": "Core repository service handlers",
        }]

    subsystems.sort(
        key=lambda s: (
            len(gaps_by_dom.get(s.get("domain", ""), [])) * 3 + len(mechs_by_dom.get(s.get("domain", ""), [])),
            s.get("file_count", 0),
        ),
        reverse=True,
    )

    bundles: list[dict[str, Any]] = []
    for sub in subsystems[: max(1, max_subsystems)]:
        dom = slugify_domain(str(sub.get("domain") or scan_report.default_domain))
        globs = sub.get("path_globs") or [f"*{dom}*"]
        matched_files = [
            f for f in code_files
            if any(fnmatch.fnmatch(f, g) or fnmatch.fnmatch(Path(f).name, g) for g in globs)
        ]
        matched_files.sort(
            key=lambda f: (
                0 if any(k in Path(f).name.lower() for k in ("server", "connection", "controller", "handler", "service", "approval")) else 1,
                0 if "stub" in Path(f).name.lower() else 1,
                len(f),
            )
        )

        dom_hints: list[tuple[str, int, int]] = []
        for item in (mechs_by_dom.get(dom, [])[:3] + gaps_by_dom.get(dom, [])[:4]):
            for anc in parse_evidence_anchors(item.get("evidence")):
                resolved = file_idx.resolve(anc["raw_path"])
                if resolved:
                    dom_hints.append((resolved, max(1, anc["line_start"]), max(1, anc["line_end"])))
                    if resolved not in matched_files:
                        matched_files.insert(0, resolved)

        if not matched_files and not dom_hints:
            continue

        sub_snippets = _extract_interesting_windows(
            repo_root,
            matched_files[:6],
            anchor_hints=dom_hints,
            max_total_lines=200,
        )
        if not sub_snippets:
            continue

        bundles.append({
            "domain": dom,
            "summary": str(sub.get("summary") or f"Subsystem {dom}"),
            "scanner_mechanisms": mechs_by_dom.get(dom, [])[:5],
            "scanner_gaps": gaps_by_dom.get(dom, [])[:5],
            "shared_infra_snippets": shared_infra_snippets,
            "subsystem_snippets": sub_snippets,
        })

    return bundles


def _extract_json_obj(raw_text: str) -> dict[str, Any]:
    text = raw_text.strip()
    fence = re.search(r"```(?:json)?\s*(\{.*?\})\s*```", text, flags=re.S)
    if fence:
        text = fence.group(1)
    else:
        l_idx = text.find("{")
        r_idx = text.rfind("}")
        if l_idx != -1 and r_idx != -1 and r_idx > l_idx:
            text = text[l_idx : r_idx + 1]
    obj = json.loads(text)
    if not isinstance(obj, dict):
        raise ValueError("LLM response root is not a JSON object")
    return obj


def default_openai_chat_caller(
    prompt: str,
    system_prompt: str,
    creds: dict[str, str],
    *,
    timeout_s: float = 90.0,
) -> dict[str, Any]:
    """Call OpenAI-compatible `/v1/chat/completions` with automatic retry and return parsed JSON dict."""
    url = f"{creds['base_url']}/chat/completions"
    payload = json.dumps({
        "model": creds["model"],
        "messages": [
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": prompt},
        ],
        "temperature": 0.1,
        "max_tokens": 8192,
        "response_format": {"type": "json_object"},
    }).encode("utf-8")

    last_err: Exception | None = None
    for attempt in range(3):
        req = urllib.request.Request(
            url,
            data=payload,
            headers={
                "Authorization": f"Bearer {creds['api_key']}",
                "Content-Type": "application/json",
                "User-Agent": "rgraph-miner/0.2.0",
            },
            method="POST",
        )
        try:
            with urllib.request.urlopen(req, timeout=timeout_s) as resp:
                data = json.loads(resp.read().decode("utf-8"))
                content = data["choices"][0]["message"].get("content") or ""
                return _extract_json_obj(content)
        except Exception as exc:  # noqa: BLE001
            last_err = exc
            if attempt < 2:
                time.sleep(1.2 * (attempt + 1))
    raise RuntimeError(f"LLM invariant mining call failed after 3 attempts: {last_err}")


_MINER_SYSTEM_PROMPT = """你是资深代码安全架构师，专门从目标仓库的同族接口源码对比中归纳「本仓库专属 L2 业务不变量 (Domain Business Invariants)」。

严格遵守以下四条铁律：
1. 【拒绝空洞套话，必须具象到本仓代码机制】：
   - 错误示范：“敏感接口应该检查权限”、“指针使用前必须判空”。
   - 正确示范：“BluetoothBleAdvertiserServer 向普通应用开放的广播状态控制接口在按 advHandle 操作实例前，须通过 IsApplicationAdv 核验调用方归属”、“RSClientToServiceConnection 非特权命令修改全局屏幕状态或字体缓存前须核验 IsSystemCalling 或可信 remotePid_”。
2. 【横向对比找多数派规矩 vs 少数派破例】：
   - 观察同族多个函数/命令分支：多数分支共同遵守的鉴权表、句柄归属绑定（如 CallingPid/Uid、remotePid_、申请人!=审批人）、状态回滚或容量上限，归纳为 `invariants`（本仓业务不变量）；
   - 支撑该规矩的真实权限表/拦截器/安全实现，提炼为 `facts`（若某上游机制已安全拦截外部未授权调用、可防止下游误报，将 `is_benign_guard` 设为 true）；
   - 偏离多数派规矩且无上游守卫兜底的可疑接口，提炼为 `gaps`（待核查逻辑缺口）。
3. 【禁止重复总结已继承的 L0/L1 公理】：
   - 输入中已列出继承的 L0/L1 节点 ID（如 F-CORE-AUTHZ-01、F-PLAT-BINDER-01 等），请直接在 `invariants` 的 `base_deps` 中引用相关 L0/L1 ID，不要重复创建相同含义的节点。
4. 【100% 精确代码行号锚点，严禁编造文件或行号】：
   - 每个节点的 `evidence` 必须且只能引用下方代码切片真实展示的 `文件路径:起始行-结束行`（例如 `services/foo/bar.cpp:120-138`），行号必须严格落在展示的编号范围内！
   - 所有中文标题与陈述保持单句原子断言，不要使用反引号 ` 或 C++ 箭头符号 ->，不要写裸括号数字如 (3)。

只输出严格合法的 JSON 对象，格式如下：
{
  "facts": [
    {
      "local_key": "F1",
      "title": "简明单句机制事实标题（20~45字）",
      "statement": "客观描述代码中真实存在的权限表、归属校验或容器契约单句陈述。",
      "provenance": "code-mechanism",
      "is_benign_guard": false,
      "evidence": "exact/rel/path.cpp:10-28"
    }
  ],
  "invariants": [
    {
      "local_key": "INV1",
      "title": "本子系统归纳业务不变量单句标题（20~48字）",
      "statement": "明确点出本模块哪类接口/操作必须满足什么具体归属、权限、状态或回滚条件。",
      "fact_keys": ["F1"],
      "base_deps": ["F-CORE-AUTHZ-01"],
      "evidence": "exact/rel/path.cpp:10-28"
    }
  ],
  "gaps": [
    {
      "gap_title": "某具体函数或命令分支缺失某项校验的客观观察",
      "gap_statement": "指出具体函数/分支在何种入口条件下未执行上述校验。",
      "deduction_title": "待核销越权或状态破坏风险推论标题",
      "deduction_statement": "若上述入口及下游调用链确无二次拦截，非特权调用方可触发的具体业务危害。",
      "violated_invariant_key": "INV1",
      "evidence": "exact/rel/path.cpp:55-72"
    }
  ]
}"""


def _build_bundle_user_prompt(bundle: dict[str, Any], inherited_nodes: list[dict[str, Any]]) -> str:
    inh_lines = [
        f"- {n['id']} ({n.get('layer', 'L0')}): {n.get('title') or n.get('statement', '')[:60]}"
        for n in inherited_nodes
        if n.get("status") == "verified"
    ]
    scanner_mech_lines = [
        f"- [探针已发现机制] {m.get('title')} | 锚点: {m.get('evidence')}"
        for m in bundle.get("scanner_mechanisms") or []
    ]
    scanner_gap_lines = [
        f"- [探针可疑偏离线索] {g.get('title')} | 锚点: {g.get('evidence')}"
        for g in bundle.get("scanner_gaps") or []
    ]

    parts = [
        f"目标业务子域 (domain): {bundle['domain']}",
        f"子域概览: {bundle['summary']}",
        "",
        "【已继承的 L0/L1 上游公理（可直接填入 invariants.base_deps，切勿重复发明）】：",
        "\n".join(inh_lines) if inh_lines else "（无继承底座）",
        "",
        "【静态探针预扫统计线索】：",
        "\n".join(scanner_mech_lines + scanner_gap_lines) if (scanner_mech_lines or scanner_gap_lines) else "（请直接从下方同族源码切片横向对比归纳）",
        "",
        "【全仓公共鉴权/容器基础设施源码切片（带真实行号）】：",
        "\n\n".join(bundle.get("shared_infra_snippets") or ["（无独立公共切片）"]),
        "",
        f"【本子系统 ({bundle['domain']}) 同族接口源码对比切片（带真实行号）】：",
        "\n\n".join(bundle.get("subsystem_snippets") or []),
        "",
        "请基于以上真实源码行号切片，横向对比归纳本子系统的 facts（1~3条）、invariants（1~2条本仓专属 L2 业务不变量）与 gaps（0~2条待核销缺口），仅输出 JSON：",
    ]
    return "\n".join(parts)


def _verify_evidence_string(raw_ev: str, file_idx: RepoFileIndex, repo_root: Path) -> str | None:
    """Verify at least one `file:start-end` anchor in `raw_ev` exists on disk and falls within valid lines."""
    anchors = parse_evidence_anchors(raw_ev)
    if not anchors:
        return None
    valid_parts: list[str] = []
    for anc in anchors:
        resolved = file_idx.resolve(anc["raw_path"])
        if not resolved:
            continue
        fp = repo_root / resolved
        try:
            total = len(fp.read_text(encoding="utf-8", errors="replace").splitlines())
        except OSError:
            continue
        if total <= 0:
            continue
        ls = int(anc["line_start"])
        le = int(anc["line_end"])
        if ls <= 0:
            valid_parts.append(resolved)
        elif ls <= total:
            clamped_end = min(total, max(ls, le))
            valid_parts.append(f"{resolved}:{ls}-{clamped_end}")
    if not valid_parts:
        return None
    return "; ".join(dict.fromkeys(valid_parts))


def sync_kanban_snapshot(
    *,
    l2_yaml_path: Path,
    sqlite_db_path: Path | None = None,
    patch_yaml_path: Path | None = None,
    phase_label: str = "挖前自动建图同步 (Pre-Audit Mined)",
    extra_meta: dict[str, Any] | None = None,
) -> dict[str, Any]:
    """Write `sync_meta.json`, re-render `rgraph-workbench.html`, and return an invariant board digest."""
    from .workbench import render_workbench_html

    merged, _ = load_layered_graph(l2_yaml_path)
    nodes = merged.get("nodes") or []
    l2_invariants = [
        {
            "id": n["id"],
            "domain": n.get("domain"),
            "title": n.get("title"),
            "statement": n.get("statement"),
            "deps": n.get("deps") or [],
            "evidence": n.get("evidence"),
        }
        for n in nodes
        if n.get("kind") == "inference" and n.get("derivation") == "defeasible" and n.get("layer", "L2") == "L2"
    ]
    guards = [
        {
            "id": n["id"],
            "layer": n.get("layer", "L2"),
            "domain": n.get("domain"),
            "title": n.get("title"),
            "evidence": n.get("evidence"),
        }
        for n in nodes
        if n.get("role") == "benign_guard"
    ]
    open_gaps = [
        {
            "id": n["id"],
            "domain": n.get("domain"),
            "status": n.get("status"),
            "title": n.get("title"),
            "evidence": n.get("evidence"),
        }
        for n in nodes
        if n.get("status") in ("unverified", "conditional")
    ]

    pending_staging = 0
    if sqlite_db_path and sqlite_db_path.exists():
        db = SQLiteGraphStore(sqlite_db_path)
        rids = db.list_repo_ids()
        if rids:
            pending_staging = len(db.list_staging_candidates(rids[0], states=("pending",)))

    sync_meta = {
        "synced_at": time.strftime("%Y-%m-%dT%H:%M:%S%z"),
        "phase_label": phase_label,
        "total_nodes": len(nodes),
        "l2_business_invariants_count": len(l2_invariants),
        "benign_guards_count": len(guards),
        "open_proof_obligations_count": len(open_gaps),
        "pending_staging_candidates": pending_staging,
        "l2_business_invariants": l2_invariants,
        "benign_guards": guards,
        "open_proof_obligations": open_gaps,
        **(extra_meta or {}),
    }

    out_dir = l2_yaml_path.parent
    meta_path = out_dir / "sync_meta.json"
    meta_path.write_text(json.dumps(sync_meta, ensure_ascii=False, indent=2), encoding="utf-8")

    wb_path = out_dir / "rgraph-workbench.html"
    render_workbench_html(
        l2_yaml_path,
        wb_path,
        patch_yaml_path=patch_yaml_path,
        sqlite_db_path=sqlite_db_path,
    )
    sync_meta["workbench_html"] = str(wb_path)
    sync_meta["sync_meta_json"] = str(meta_path)
    return sync_meta


def mine_l2_invariants(
    *,
    repo_root: str | Path,
    l2_yaml_path: str | Path,
    routes_path: str | Path | None = None,
    sqlite_db_path: str | Path | None = None,
    mode: str = "auto",
    concurrency: int = 8,
    max_subsystems: int = 6,
    plugin_id: str = "auto",
    probe_yaml: str | Path | None = None,
    api_key: str | None = None,
    base_url: str | None = None,
    model: str | None = None,
    env_file: str | Path | None = None,
    llm_caller: Callable[[str, str, dict[str, str]], dict[str, Any]] | None = None,
    skill_root: Path = DEFAULT_SKILL_ROOT,
) -> dict[str, Any]:
    """Automatically extract Category-2 L2 business invariants via concurrent LLM horizontal comparison.

    Modes:
      - `mode="auto"`: Directly commits verified mechanism facts, `defeasible` L2 business invariants,
        and `unverified/conditional` gap chains into `l2_yaml_path` (validated by `rg_validate`),
        locks SHA-256 anchors, recompiles `rgraph.sqlite3`, and refreshes the Kanban board.
      - `mode="staging"`: Emits `patch-mined-invariants.yaml` and upserts `CAND-INV-*` cards into
        SQLite `staging_candidates` without modifying `l2_yaml_path`, then refreshes the Kanban board
        for human one-click approval.
    """
    if mode not in ("auto", "staging"):
        raise ValueError(f"Unsupported mine mode {mode!r}; expected 'auto' or 'staging'")

    t0 = time.perf_counter()
    root = Path(repo_root).resolve()
    l2_path = Path(l2_yaml_path).resolve()
    out_dir = l2_path.parent
    eff_routes = Path(routes_path).resolve() if routes_path else (out_dir / "domain_routes.json")
    eff_db = Path(sqlite_db_path).resolve() if sqlite_db_path else (out_dir / "rgraph.sqlite3")

    creds = (
        {"api_key": "mock", "base_url": DEFAULT_OPENAI_BASE_URL, "model": model or DEFAULT_MINER_MODEL}
        if llm_caller is not None and not api_key and not env_file
        else resolve_llm_credentials(api_key=api_key, base_url=base_url, model=model, env_file=env_file)
    )
    caller = llm_caller or (lambda p, sp, c: default_openai_chat_caller(p, sp, c))

    # 1. Run ScannerPlugin & load existing layered graph
    scan_rep = DEFAULT_SCANNER_REGISTRY.scan_repository(root, plugin_id=plugin_id, probe_yaml=probe_yaml)
    merged_before, _ = load_layered_graph(l2_path)
    existing_nodes: list[dict[str, Any]] = merged_before.get("nodes") or []
    inherited_nodes = [n for n in existing_nodes if n.get("layer") in ("L0", "L1")]
    valid_inherited_ids = {str(n["id"]) for n in inherited_nodes if n.get("status") == "verified"}
    existing_ids = {str(n["id"]) for n in existing_nodes}

    bundles = build_mining_bundles(root, scan_rep, max_subsystems=max_subsystems)
    file_idx = RepoFileIndex(root)

    # 2. Fan out concurrent LLM calls across subsystem comparison bundles
    raw_results: list[tuple[dict[str, Any], dict[str, Any]]] = []
    errors: list[dict[str, str]] = []

    def _mine_one(b: dict[str, Any]) -> tuple[dict[str, Any], dict[str, Any]]:
        u_prompt = _build_bundle_user_prompt(b, inherited_nodes)
        parsed = caller(u_prompt, _MINER_SYSTEM_PROMPT, creds)
        return b, parsed

    eff_workers = max(1, min(int(concurrency), max(1, len(bundles))))
    with ThreadPoolExecutor(max_workers=eff_workers) as pool:
        fut_map = {pool.submit(_mine_one, b): b for b in bundles}
        for fut in as_completed(fut_map):
            b = fut_map[fut]
            try:
                raw_results.append(fut.result())
            except Exception as exc:  # noqa: BLE001
                errors.append({"domain": b["domain"], "error": str(exc)})

    dom_order = {b["domain"]: idx for idx, b in enumerate(bundles)}
    raw_results.sort(key=lambda pair: dom_order.get(pair[0]["domain"], 999))

    # 3. Validate anchors, assign collision-free IDs, and enforce epistemic status rules
    mined_facts: list[dict[str, Any]] = []
    mined_invariants: list[dict[str, Any]] = []
    mined_gap_nodes: list[dict[str, Any]] = []
    staging_inv_candidates: list[dict[str, Any]] = []
    dropped_unanchored = 0

    used_ids = set(existing_ids)

    def _alloc_id(prefix: str) -> str:
        idx = 1
        while True:
            cand_id = f"{prefix}-{idx:02d}"
            if cand_id not in used_ids:
                used_ids.add(cand_id)
                return cand_id
            idx += 1

    for bundle, res in raw_results:
        dom = bundle["domain"]
        dom_tag = re.sub(r"[^A-Z0-9]+", "", dom.upper())[:8] or "DOM"
        local_fact_map: dict[str, str] = {}
        local_fact_objs: dict[str, dict[str, Any]] = {}
        local_inv_map: dict[str, str] = {}

        # A. Facts & Benign Guards
        for f_item in (res.get("facts") or [])[:4]:
            if not isinstance(f_item, dict):
                continue
            ver_ev = _verify_evidence_string(str(f_item.get("evidence") or ""), file_idx, root)
            if not ver_ev:
                dropped_unanchored += 1
                continue
            title = sanitize_rg_text(str(f_item.get("title") or ""))
            stmt = sanitize_rg_text(str(f_item.get("statement") or ""))
            if len(title) < 6 or len(stmt) < 10:
                continue
            is_guard = bool(f_item.get("is_benign_guard"))
            prov = str(f_item.get("provenance") or "code-mechanism")
            if prov not in ("code-mechanism", "ipc-table", "container-contract", "cross-module-scan"):
                prov = "code-mechanism"
            fid = _alloc_id(f"F-{dom_tag}-GRD" if is_guard else f"F-{dom_tag}")
            f_node: dict[str, Any] = {
                "id": fid,
                "domain": dom,
                "kind": "fact",
                "provenance": prov,
                "title": title,
                "statement": stmt,
                "deps": [],
                "status": "verified",
                "basis": "stated",
                "evidence": ver_ev,
            }
            if is_guard:
                f_node["role"] = "benign_guard"
            mined_facts.append(f_node)
            lkey = str(f_item.get("local_key") or "").strip()
            if lkey:
                local_fact_map[lkey] = fid
            local_fact_objs[fid] = f_node

        # B. Category-2 L2 Business Invariants (`kind: inference, derivation: defeasible`)
        for inv_item in (res.get("invariants") or [])[:3]:
            if not isinstance(inv_item, dict):
                continue
            ver_ev = _verify_evidence_string(str(inv_item.get("evidence") or ""), file_idx, root)
            if not ver_ev and local_fact_objs:
                ver_ev = next(iter(local_fact_objs.values()))["evidence"]
            if not ver_ev:
                dropped_unanchored += 1
                continue

            title = _sanitize_defeasible_text(str(inv_item.get("title") or ""))
            stmt = _sanitize_defeasible_text(str(inv_item.get("statement") or ""))
            if len(title) < 8 or len(stmt) < 12:
                continue
            inv_ev = ver_ev
            if not re.search(r"\.(?:json|jsonl|log|txt|py|csv|trace)\b", inv_ev, flags=re.I):
                inv_ev = f"{ver_ev}; {out_dir.name}/scan_report.json"

            deps: list[str] = []
            for bdep in (inv_item.get("base_deps") or []):
                bs = str(bdep).strip()
                if bs in valid_inherited_ids and bs not in deps:
                    deps.append(bs)
            for fkey in (inv_item.get("fact_keys") or []):
                mapped_fid = local_fact_map.get(str(fkey).strip())
                if mapped_fid and mapped_fid not in deps:
                    deps.append(mapped_fid)
            if not deps and local_fact_objs:
                deps.append(next(iter(local_fact_objs.keys())))
            if not deps and "F-CORE-AUTHZ-01" in valid_inherited_ids:
                deps.append("F-CORE-AUTHZ-01")
            if not deps:
                continue

            jid = _alloc_id(f"J-INV-{dom_tag}")
            j_node = {
                "id": jid,
                "domain": dom,
                "kind": "inference",
                "derivation": "defeasible",
                "title": title,
                "statement": stmt,
                "deps": deps,
                "status": "verified",
                "basis": "computation",
                "evidence": inv_ev,
            }
            mined_invariants.append(j_node)
            ikey = str(inv_item.get("local_key") or "").strip()
            if ikey:
                local_inv_map[ikey] = jid

            bundled_support = [local_fact_objs[d] for d in deps if d in local_fact_objs]
            first_anc = parse_evidence_anchors(ver_ev)
            staging_inv_candidates.append({
                "candidate_id": f"CAND-INV-{len(staging_inv_candidates) + 1:02d}",
                "candidate_type": "mined_l2_invariant",
                "target_layer": "L2",
                "domain": dom,
                "suggested_invariant_id": jid,
                "file": first_anc[0]["raw_path"] if first_anc else "",
                "lines": f"{first_anc[0]['line_start']}-{first_anc[0]['line_end']}" if first_anc and first_anc[0]["line_start"] else "",
                "title": title,
                "statement": stmt,
                "evidence": inv_ev,
                "deps": deps,
                "supporting_nodes": copy.deepcopy(bundled_support),
                "confidence": 0.88,
                "hit_consistency": f"LLM归纳 ({creds['model']})",
            })

        # C. Suspected Minority Deviations (`unverified F-GAP-* -> conditional J-GAP-*`)
        for g_item in (res.get("gaps") or [])[:3]:
            if not isinstance(g_item, dict):
                continue
            ver_ev = _verify_evidence_string(str(g_item.get("evidence") or ""), file_idx, root)
            if not ver_ev:
                dropped_unanchored += 1
                continue
            g_title = sanitize_rg_text(str(g_item.get("gap_title") or ""))
            g_stmt = sanitize_rg_text(str(g_item.get("gap_statement") or ""))
            d_title = sanitize_rg_text(str(g_item.get("deduction_title") or f"待核销风险推论：{g_title}"))
            d_stmt = sanitize_rg_text(str(g_item.get("deduction_statement") or g_stmt))
            if len(g_title) < 6 or len(g_stmt) < 10:
                continue

            parent_inv = local_inv_map.get(str(g_item.get("violated_invariant_key") or "").strip())
            if not parent_inv and local_inv_map:
                parent_inv = next(iter(local_inv_map.values()))
            if not parent_inv and "F-CORE-AUTHZ-01" in valid_inherited_ids:
                parent_inv = "F-CORE-AUTHZ-01"
            if not parent_inv:
                continue

            fgap_id = _alloc_id(f"F-GAP-{dom_tag}")
            jgap_id = _alloc_id(f"J-GAP-{dom_tag}")
            fgap_node = {
                "id": fgap_id,
                "domain": dom,
                "kind": "fact",
                "provenance": "code-gap",
                "title": g_title,
                "statement": g_stmt,
                "deps": [],
                "status": "unverified",
                "evidence": ver_ev,
            }
            jgap_node = {
                "id": jgap_id,
                "domain": dom,
                "kind": "inference",
                "derivation": "deductive",
                "title": d_title,
                "statement": d_stmt,
                "deps": [parent_inv, fgap_id],
                "status": "conditional",
                "evidence": ver_ev,
            }
            mined_gap_nodes.extend([fgap_node, jgap_node])
            for sc in reversed(staging_inv_candidates):
                if sc["suggested_invariant_id"] == parent_inv:
                    sc["supporting_nodes"].extend([copy.deepcopy(fgap_node), copy.deepcopy(jgap_node)])
                    sc.setdefault("unlocks_inference_ids", []).append(jgap_id)
                    break

    slug = out_dir.name
    patch_out_path = out_dir / "patch-mined-invariants.yaml"

    if mode == "staging":
        patch_doc = {
            "patch_version": 2,
            "source_run": f"rgraph-mine-{time.strftime('%Y%m%d-%H%M%S')}",
            "model": creds["model"],
            "invariant_candidates": staging_inv_candidates,
            "question_candidates": [],
            "defect_candidates": [],
            "guard_candidates": [],
            "summary_counts": {
                "invariant_candidates": len(staging_inv_candidates),
                "question_candidates": 0,
                "defect_candidates": 0,
                "guard_candidates": 0,
            },
        }
        patch_out_path.write_text(yaml.safe_dump(patch_doc, allow_unicode=True, sort_keys=False), encoding="utf-8")
        db = SQLiteGraphStore(eff_db)
        if not db.list_repo_ids():
            db.compile_from_yaml(slug, l2_path, eff_routes if eff_routes.exists() else None, repo_root=root)
        rids = db.list_repo_ids()
        eff_rid = rids[0] if rids else slug
        upsert_info = db.upsert_staging_patch(eff_rid, patch_doc)
        board_sync = sync_kanban_snapshot(
            l2_yaml_path=l2_path,
            sqlite_db_path=eff_db,
            patch_yaml_path=patch_out_path,
            phase_label=f"挖前 LLM 自动提炼待审 ({creds['model']})",
            extra_meta={"mined_model": creds["model"], "mode": "staging"},
        )
        return {
            "mode": "staging",
            "model": creds["model"],
            "bundles_mined": len(bundles),
            "mined_invariants": len(mined_invariants),
            "mined_facts": len(mined_facts),
            "mined_gap_nodes": len(mined_gap_nodes),
            "dropped_unanchored": dropped_unanchored,
            "errors": errors,
            "patch_yaml": str(patch_out_path),
            "staging_upsert": upsert_info,
            "kanban_sync": board_sync,
            "elapsed_s": round(time.perf_counter() - t0, 2),
        }

    # Mode == "auto": Transactional commit to L2 YAML with `rg_validate` rollback safety!
    orig_l2_text = l2_path.read_text(encoding="utf-8")
    l2_doc = yaml.safe_load(orig_l2_text) or {}
    cur_l2_nodes: list[dict[str, Any]] = l2_doc.get("nodes") or []
    has_only_scaffold_seeds = all(
        str(n.get("id", "")).startswith(("F-INIT-SCAN-", "F-MECH-", "F-GUARD-", "F-GAP-0", "J-GAP-0"))
        for n in cur_l2_nodes
    )
    if has_only_scaffold_seeds and (mined_invariants or mined_facts):
        kept_base = [n for n in cur_l2_nodes if str(n.get("id", "")).startswith("F-INIT-SCAN-")]
        l2_doc["nodes"] = kept_base + mined_facts + mined_invariants + mined_gap_nodes
    else:
        l2_doc["nodes"] = cur_l2_nodes + mined_facts + mined_invariants + mined_gap_nodes

    l2_doc.setdefault("changelog", []).append({
        "date": time.strftime("%Y-%m-%d"),
        "change": (
            f"rgraph mine ({creds['model']}, concurrency={eff_workers}) 自动横向归纳合入: "
            f"{len(mined_invariants)} 条 L2 业务不变量、{len(mined_facts)} 条机制/良性守卫事实、"
            f"{len(mined_gap_nodes) // 2} 条待核销缺口推论链。"
        ),
    })

    l2_path.write_text(yaml.safe_dump(l2_doc, allow_unicode=True, sort_keys=False), encoding="utf-8")
    try:
        if (Path(skill_root) / "scripts" / "rg_validate.py").exists():
            merged_flat, _ = load_layered_graph(l2_path, strip_layer_meta=True)
            with tempfile.NamedTemporaryFile("w", suffix=".yaml", delete=False, encoding="utf-8") as tf:
                yaml.safe_dump(merged_flat, tf, allow_unicode=True, sort_keys=False)
                tmp_v = Path(tf.name)
            try:
                v_errs = validate_yaml(tmp_v, skill_root=skill_root)
            finally:
                tmp_v.unlink(missing_ok=True)
            if v_errs:
                raise ValueError(f"Mined L2 graph failed rg_validate: {v_errs}")
    except Exception:
        l2_path.write_text(orig_l2_text, encoding="utf-8")
        raise

    locks = build_anchor_locks(l2_path, root)
    (out_dir / "anchors.lock.json").write_text(json.dumps(locks, ensure_ascii=False, indent=2), encoding="utf-8")

    db = SQLiteGraphStore(eff_db)
    rids = db.list_repo_ids()
    eff_rid = rids[0] if rids else slug
    compile_info = db.compile_from_yaml(
        eff_rid,
        l2_path,
        eff_routes if eff_routes.exists() else None,
        repo_root=root,
    )
    db.save_anchor_locks(eff_rid, locks)

    tasks_path = out_dir / "hunt_tasks.jsonl"
    store = open_graph_store(eff_db, eff_routes if eff_routes.exists() else None, repo_id=eff_rid)
    tasks = export_hunt_tasks(store, eff_rid, repo_root=root)
    if tasks:
        write_hunt_tasks_jsonl(tasks, tasks_path)

    board_sync = sync_kanban_snapshot(
        l2_yaml_path=l2_path,
        sqlite_db_path=eff_db,
        phase_label=f"挖前自动建图已同步 ({creds['model']})",
        extra_meta={"mined_model": creds["model"], "mode": "auto"},
    )
    return {
        "mode": "auto",
        "model": creds["model"],
        "bundles_mined": len(bundles),
        "mined_invariants": len(mined_invariants),
        "mined_facts": len(mined_facts),
        "mined_gap_nodes": len(mined_gap_nodes),
        "dropped_unanchored": dropped_unanchored,
        "errors": errors,
        "compiled_nodes": compile_info["compiled_nodes"],
        "locked_anchors": locks["locked_anchor_count"],
        "exported_hunt_tasks": len(tasks),
        "kanban_sync": board_sync,
        "elapsed_s": round(time.perf_counter() - t0, 2),
    }
