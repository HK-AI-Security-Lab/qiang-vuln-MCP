"""Built-in multi-language ScannerPlugin implementations (OHOS C++ SA, Java, Go, Generic)."""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any

from .base import (
    DEFAULT_SCANNER_REGISTRY,
    PluginScanReport,
    collect_repo_files,
    sanitize_rg_text,
    slugify_domain,
)
from .ohos_cpp import OhosCppScanner


def _infer_ohos_domain_from_path(rel_posix: str) -> str:
    """Derive a concise domain slug from an OpenHarmony Stub/Server/Connection path."""
    stem = Path(rel_posix).stem.lower()
    for prefix in ("bluetooth_", "rs_iclient_to_", "rs_client_to_", "rsi_", "rs_", "ohos_"):
        if stem.startswith(prefix):
            stem = stem[len(prefix) :]
    for suffix in (
        "_ipc_interface_code_access_verifier",
        "_access_verifier",
        "_connection_stub",
        "_connection",
        "_server_stub",
        "_stub",
        "_server",
        "_service",
        "_manager",
    ):
        if stem.endswith(suffix) and len(stem) > len(suffix) + 1:
            stem = stem[: -len(suffix)]
    slug = slugify_domain(stem)
    if slug in ("", "host", "common", "base", "ipc"):
        # Fall back to parent directory hint
        parts = [p for p in Path(rel_posix).parts[:-1] if p.lower() not in ("src", "ipc", "zidl", "server", "service", "core", "transaction", "main")]
        if parts:
            slug = slugify_domain(parts[-1])
    return slug or "ipc-core"


class OhosCppSaPlugin:
    """Built-in plugin for OpenHarmony C/C++ SystemAbility repositories (Table & AccessVerifier styles)."""

    plugin_id = "ohos-cpp-sa"
    title = "OpenHarmony C/C++ SystemAbility Probe (Stub Table + AccessVerifier + IPC Lifecycle)"
    description = "Auto-detects OpenHarmony C/C++ SA Stubs, RSInterfaceCodeAccessVerifier classes, handle ownership checks, async IPCSkeleton misuse, and Parcel loops."
    recommended_extends = "ohos-sa"

    def detect(self, repo_root: Path, rel_files: list[str]) -> int:
        cpp_files = [f for f in rel_files if f.endswith((".cpp", ".cc", ".h", ".hpp"))]
        if not cpp_files:
            return 0
        score = 0
        stub_cnt = sum(1 for f in cpp_files if f.endswith("_stub.cpp"))
        if stub_cnt >= 1:
            score += 65 if stub_cnt < 3 else 75
        if any(f.endswith(("_server.cpp", "_service.cpp", "_connection.cpp")) for f in cpp_files):
            score += 10
        if any("access_verifier" in f for f in cpp_files):
            score += 15
        if (repo_root / "bundle.json").exists() or any(f.endswith("bundle.json") for f in rel_files[:500]):
            score += 15
        if score == 0:
            # Quick content sample on up to 8 C++ files for IRemoteStub / IPCSkeleton
            for rel in cpp_files[:8]:
                try:
                    head = (repo_root / rel).read_text(encoding="utf-8", errors="replace")[:4000]
                except OSError:
                    continue
                if "IRemoteStub" in head or "IPCSkeleton" in head or "SystemAbility" in head:
                    score += 65
                    break
        return min(98, score)

    def scan(self, repo_root: Path, rel_files: list[str] | None = None) -> PluginScanReport:
        root = Path(repo_root).resolve()
        raw = OhosCppScanner(root).scan_repository()
        stubs_sec = raw["stubs"]
        servers_sec = raw["servers"]
        parcels_sec = raw["parcels"]
        verifiers_sec = stubs_sec.get("access_verifiers") or {}

        domain_files: dict[str, set[str]] = {}
        domain_globs: dict[str, set[str]] = {}
        domain_symbols: dict[str, set[str]] = {}

        def _reg_dom(rel_file: str, sym: str | None = None) -> str:
            dom = _infer_ohos_domain_from_path(rel_file)
            domain_files.setdefault(dom, set()).add(rel_file)
            stem_base = re.sub(r"(_stub|_server|_service|_connection|_proxy)$", "", Path(rel_file).stem)
            if len(stem_base) >= 3:
                domain_globs.setdefault(dom, set()).add(f"*{stem_base}*")
            if sym and re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", sym):
                domain_symbols.setdefault(dom, set()).add(sym)
            return dom

        mechanisms: list[dict[str, Any]] = []
        gap_seeds: list[dict[str, Any]] = []

        # 1. AccessVerifier classes (e.g. graphic_graphic_2d Rosen architecture)
        for vf in verifiers_sec.get("verifiers") or []:
            rel = vf["file"]
            dom = _reg_dom(rel)
            u_cnt = int(vf.get("unprivileged_codes_count") or 0)
            s_cnt = int(vf.get("system_calling_codes_count") or 0)
            if u_cnt > 0 or s_cnt > 0:
                total_lines = len((root / rel).read_text(encoding="utf-8", errors="replace").splitlines())
                end_ln = min(total_lines, 60) if total_lines else 1
                mechanisms.append({
                    "domain": dom,
                    "role": None,
                    "provenance": "ipc-table",
                    "title": sanitize_rg_text(f"{Path(rel).stem} 集中分级管控 {s_cnt} 个系统专属命令与 {u_cnt} 个普通开放命令"),
                    "statement": sanitize_rg_text(
                        f"{Path(rel).name} 通过命令级鉴权器将系统命令拦截在 IsSystemCalling，同时对 {u_cnt} 个普通应用命令直接放行。"
                    ),
                    "evidence": f"{rel}:1-{max(1, end_ln)}",
                    "file": rel,
                    "line_start": 1,
                    "line_end": max(1, end_ln),
                })

        # 2. Stubs summary + zero-permission IPC commands
        for st in stubs_sec.get("stubs") or []:
            rel = st["file"]
            dom = _reg_dom(rel)
            if st.get("extract_pid_checks", 0) > 0:
                total_lines = len((root / rel).read_text(encoding="utf-8", errors="replace").splitlines())
                mechanisms.append({
                    "domain": dom,
                    "role": None,
                    "provenance": "code-mechanism",
                    "title": sanitize_rg_text(f"{Path(rel).name} 在 Stub 分发层包含基于调用方 PID 的归属核验分支"),
                    "statement": sanitize_rg_text(
                        f"{Path(rel).name} 在部分 IPC 命令入口使用 ExtractPid 或 IsValidCallingPid 比对调用方进程标识。"
                    ),
                    "evidence": f"{rel}:1-{min(max(1, total_lines), 80)}",
                    "file": rel,
                    "line_start": 1,
                    "line_end": min(max(1, total_lines), 80),
                })

        for zp in (stubs_sec.get("zero_permission_ipc_entries") or [])[:12]:
            rel = zp["file"]
            ln = int(zp["line"])
            dom = _reg_dom(rel, zp.get("handler"))
            gap_seeds.append({
                "domain": dom,
                "attack_class": "auth_bypass",
                "title": sanitize_rg_text(f"{Path(rel).name} 命令 {zp['cmd']} 设为零权限开放需核实服务端二次鉴权"),
                "statement": sanitize_rg_text(
                    f"{Path(rel).name} 将命令 {zp['cmd']} 的权限项配置为空或零权限，需核实下游实现 {zp['handler']} 是否校验调用方身份或句柄归属。"
                ),
                "evidence": f"{rel}:{max(1, ln - 2)}-{ln + 4}",
                "file": rel,
                "line_start": max(1, ln - 2),
                "line_end": ln + 4,
            })

        for swm in (stubs_sec.get("stubs_without_standard_macro") or [])[:8]:
            if int(swm.get("mapped_commands") or 0) == 0:
                continue
            rel = swm["file"]
            dom = _reg_dom(rel)
            total_lines = len((root / rel).read_text(encoding="utf-8", errors="replace").splitlines())
            end_ln = min(max(1, total_lines), 90)
            gap_seeds.append({
                "domain": dom,
                "attack_class": "auth_bypass",
                "title": sanitize_rg_text(f"{Path(rel).name} 未使用统一权限宏或鉴权器需逐分支核实命令门禁"),
                "statement": sanitize_rg_text(
                    f"{Path(rel).name} 在 OnRemoteRequest 分发入口未调用统一权限校验宏或 AccessVerifier，需逐个命令分支核验访问控制一致性。"
                ),
                "evidence": f"{rel}:1-{end_ln}",
                "file": rel,
                "line_start": 1,
                "line_end": end_ln,
            })

        # 3. Server / Connection caller checks (benign guards vs unverified handle gaps)
        for hm_ok in (servers_sec.get("handle_methods_with_caller_check") or [])[:8]:
            rel = hm_ok["file"]
            ln = int(hm_ok["line"])
            dom = _reg_dom(rel, hm_ok.get("class"))
            mechanisms.append({
                "domain": dom,
                "role": "benign_guard",
                "provenance": "code-mechanism",
                "title": sanitize_rg_text(f"{hm_ok['class']}::{hm_ok['method']} 在服务实现层强制校验调用方身份与句柄归属"),
                "statement": sanitize_rg_text(
                    f"{hm_ok['class']} 的 {hm_ok['method']} 方法在操作业务句柄前显式核对调用方进程身份或连接级固化 PID，阻断跨进程伪造句柄。"
                ),
                "evidence": f"{rel}:{ln}-{ln + 14}",
                "file": rel,
                "line_start": ln,
                "line_end": ln + 14,
            })

        for hm_gap in (servers_sec.get("handle_methods_without_caller_check") or [])[:10]:
            rel = hm_gap["file"]
            ln = int(hm_gap["line"])
            dom = _reg_dom(rel, hm_gap.get("class"))
            gap_seeds.append({
                "domain": dom,
                "attack_class": "auth_bypass",
                "title": sanitize_rg_text(f"{hm_gap['class']}::{hm_gap['method']} 接收客户端句柄参数未见内联调用方归属核验"),
                "statement": sanitize_rg_text(
                    f"{hm_gap['class']} 的 {hm_gap['method']} 接收客户端句柄或标识参数，函数体内未检索到调用方 UID、PID 或权限校验，需结合前置门禁核实是否可跨应用越权。"
                ),
                "evidence": f"{rel}:{ln}-{ln + 14}",
                "file": rel,
                "line_start": ln,
                "line_end": ln + 14,
            })

        for mis in servers_sec.get("async_callback_ipcskeleton_misuse") or []:
            rel = mis["file"]
            ln = int(mis["line"])
            dom = _reg_dom(rel, mis.get("callback"))
            gap_seeds.append({
                "domain": dom,
                "attack_class": "privilege_escalation",
                "title": sanitize_rg_text(f"异步回调 {mis['callback']} 误调 IPCSkeleton 读取服务自身身份"),
                "statement": sanitize_rg_text(
                    f"{Path(rel).name} 的异步通知回调 {mis['callback']} 调用了 IPCSkeleton 接口，在内部工作线程中将恒返回服务自身进程身份。"
                ),
                "evidence": f"{rel}:{ln}-{ln + 12}",
                "file": rel,
                "line_start": ln,
                "line_end": ln + 12,
            })

        subsystems = [
            {
                "domain": dom,
                "path_globs": sorted(domain_globs.get(dom) or {f"*{dom.replace('-', '_')}*"}),
                "symbols": sorted(domain_symbols.get(dom, set()))[:12],
                "entry_files": sorted(fset)[:10],
                "entry_count": len(fset),
            }
            for dom, fset in sorted(domain_files.items())
        ]

        return PluginScanReport(
            plugin_id=self.plugin_id,
            plugin_title=self.title,
            repo_root=str(root),
            match_score=95,
            recommended_extends="ohos-sa",
            default_domain="ipc-authz",
            languages=["c++", "c"],
            subsystems=subsystems,
            mechanisms=mechanisms,
            gap_seeds=gap_seeds,
            stats={
                "stubs": stubs_sec["total_stubs"],
                "stubs_without_macro": len(stubs_sec["stubs_without_standard_macro"]),
                "access_verifiers": verifiers_sec.get("total_verifiers", 0),
                "zero_perm_ipc_entries": len(stubs_sec["zero_permission_ipc_entries"]),
                "servers": servers_sec["total_servers"],
                "handle_methods_with_caller_check": servers_sec["handle_methods_with_caller_check_count"],
                "handle_methods_without_caller_check": servers_sec["handle_methods_without_caller_check_count"],
                "async_ipcskeleton_misuse": len(servers_sec["async_callback_ipcskeleton_misuse"]),
                "unbounded_parcel_loops": len(parcels_sec["unbounded_loop_candidates"]),
            },
            raw=raw,
        )


_JAVA_ENDPOINT_RE = re.compile(
    r"@(PostMapping|PutMapping|DeleteMapping|PatchMapping|RequestMapping)\b([^\n]*)\n"
    r"((?:\s*@[A-Za-z0-9_]+[^\n]*\n)*)"
    r"\s*public\s+[^\s(]+\s+([A-Za-z_]\w*)\s*\(([^)]*)\)",
    re.M,
)
_JAVA_AUTH_TOKENS = (
    "@PreAuthorize",
    "@Secured",
    "@RolesAllowed",
    "checkCallingPermission",
    "checkCallingOrSelfPermission",
    "SecurityContextHolder",
    "getCurrentUser",
    "checkPermission",
    "verifyOwner",
)


class JavaServicePlugin:
    """Built-in plugin for Java / Spring Boot / JAX-RS / Android Binder AIDL repositories."""

    plugin_id = "java-service"
    title = "Java Web & Binder Service Probe (Spring / JAX-RS / AIDL Stub)"
    description = "Scans Java Controllers & Binder Stubs for endpoint authorization annotations, ownership checks, and unguarded state-mutating routes."
    recommended_extends = "core"

    def detect(self, repo_root: Path, rel_files: list[str]) -> int:
        java_files = [f for f in rel_files if f.endswith((".java", ".kt"))]
        if not java_files:
            return 0
        score = 65
        if any(f.endswith(("pom.xml", "build.gradle", "build.gradle.kts", "AndroidManifest.xml")) for f in rel_files):
            score += 20
        return min(92, score)

    def scan(self, repo_root: Path, rel_files: list[str] | None = None) -> PluginScanReport:
        root = Path(repo_root).resolve()
        files = [f for f in (rel_files or collect_repo_files(root)) if f.endswith((".java", ".kt"))]

        domain_files: dict[str, set[str]] = {}
        domain_symbols: dict[str, set[str]] = {}
        mechanisms: list[dict[str, Any]] = []
        gap_seeds: list[dict[str, Any]] = []

        for rel in files:
            try:
                src = (root / rel).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            lines = src.splitlines()
            cls_name = Path(rel).stem
            dom_raw = re.sub(r"(Controller|Resource|ServiceImpl|Service|Stub|Handler)$", "", cls_name)
            dom = slugify_domain(dom_raw) + "-api" if dom_raw else "java-api"
            pre_class_hdr = re.split(r"\bclass\s+", src, maxsplit=1)[0]
            class_has_auth = any(tok in pre_class_hdr for tok in ("@PreAuthorize", "@Secured", "@RolesAllowed"))

            matches = list(_JAVA_ENDPOINT_RE.finditer(src))
            for idx, m in enumerate(matches):
                http_ann = m.group(1)
                extra_anns = m.group(3) or ""
                method_name = m.group(4)
                params = m.group(5)
                ln = src.count("\n", 0, m.start()) + 1
                next_ln = src.count("\n", 0, matches[idx + 1].start()) if idx + 1 < len(matches) else len(lines)
                end_ln = min(len(lines), ln + 24, max(ln, next_ln))
                body_win = "\n".join(lines[ln - 1 : end_ln])

                domain_files.setdefault(dom, set()).add(rel)
                domain_symbols.setdefault(dom, set()).add(cls_name)
                has_auth = class_has_auth or any(tok in extra_anns or tok in body_win for tok in _JAVA_AUTH_TOKENS)

                if has_auth:
                    mechanisms.append({
                        "domain": dom,
                        "role": "benign_guard",
                        "provenance": "code-mechanism",
                        "title": sanitize_rg_text(f"{cls_name}.{method_name} 入口已执行权限注解或调用方身份核验"),
                        "statement": sanitize_rg_text(
                            f"{cls_name} 的 {method_name} 接口在执行业务变更前已通过鉴权注解或安全上下文校验调用方权限。"
                        ),
                        "evidence": f"{rel}:{ln}-{end_ln}",
                        "file": rel,
                        "line_start": ln,
                        "line_end": end_ln,
                    })
                elif http_ann != "RequestMapping" or "POST" in m.group(2) or "PUT" in m.group(2) or "DELETE" in m.group(2) or params.strip():
                    gap_seeds.append({
                        "domain": dom,
                        "attack_class": "auth_bypass",
                        "title": sanitize_rg_text(f"{cls_name}.{method_name} 写操作接口未检索到方法级鉴权或资源归属校验"),
                        "statement": sanitize_rg_text(
                            f"{cls_name} 的 {method_name} 暴露了状态变更路由且接收外部请求参数，方法窗口内未见鉴权注解或租户归属比对，需核实拦截器与越权风险。"
                        ),
                        "evidence": f"{rel}:{ln}-{end_ln}",
                        "file": rel,
                        "line_start": ln,
                        "line_end": end_ln,
                    })

        if not domain_files and files:
            for rel in files[:20]:
                parts = Path(rel).parts
                dom = slugify_domain(parts[-2] if len(parts) >= 2 else Path(rel).stem)
                domain_files.setdefault(dom, set()).add(rel)

        subsystems = [
            {
                "domain": dom,
                "path_globs": sorted({f"*{Path(f).stem}*" for f in list(fset)[:6]}),
                "symbols": sorted(domain_symbols.get(dom, set()))[:10],
                "entry_files": sorted(fset)[:10],
                "entry_count": len(fset),
            }
            for dom, fset in sorted(domain_files.items())
        ]
        return PluginScanReport(
            plugin_id=self.plugin_id,
            plugin_title=self.title,
            repo_root=str(root),
            match_score=85,
            recommended_extends="core",
            default_domain="api-authz",
            languages=["java"],
            subsystems=subsystems,
            mechanisms=mechanisms[:12],
            gap_seeds=gap_seeds[:12],
            stats={
                "java_files": len(files),
                "guarded_endpoints": len(mechanisms),
                "unguarded_endpoint_candidates": len(gap_seeds),
            },
        )


_GO_HANDLER_RE = re.compile(
    r"func\s+(?:\([^)]+\)\s*)?([A-Z][A-Za-z0-9_]*)\s*\(([^)]*(?:gin\.Context|echo\.Context|http\.ResponseWriter|context\.Context)[^)]*)\)",
    re.M,
)
_GO_AUTH_TOKENS = (
    "UserID",
    "TenantID",
    "CheckPerm",
    "Verify",
    "Authorize",
    "FromIncomingContext",
    "GetString(\"user",
    "MustGet(",
    "Claims",
)


class GoServicePlugin:
    """Built-in plugin for Go HTTP (Gin / Echo / net/http) & gRPC microservice repositories."""

    plugin_id = "go-service"
    title = "Go HTTP & gRPC Microservice Probe"
    description = "Scans Go HTTP/Gin/Echo/gRPC handlers for caller identity extraction, middleware guards, and unguarded mutating RPCs."
    recommended_extends = "core"

    def detect(self, repo_root: Path, rel_files: list[str]) -> int:
        go_files = [f for f in rel_files if f.endswith(".go")]
        if not go_files:
            return 0
        return 90 if "go.mod" in rel_files or (repo_root / "go.mod").exists() else 75

    def scan(self, repo_root: Path, rel_files: list[str] | None = None) -> PluginScanReport:
        root = Path(repo_root).resolve()
        files = [f for f in (rel_files or collect_repo_files(root)) if f.endswith(".go")]

        domain_files: dict[str, set[str]] = {}
        domain_symbols: dict[str, set[str]] = {}
        mechanisms: list[dict[str, Any]] = []
        gap_seeds: list[dict[str, Any]] = []

        for rel in files:
            try:
                src = (root / rel).read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            lines = src.splitlines()
            pkg_dir = Path(rel).parent.name if Path(rel).parent.name else Path(rel).stem
            dom = slugify_domain(pkg_dir) + "-svc"

            matches = list(_GO_HANDLER_RE.finditer(src))
            for idx, m in enumerate(matches):
                fn_name = m.group(1)
                ln = src.count("\n", 0, m.start()) + 1
                next_ln = src.count("\n", 0, matches[idx + 1].start()) if idx + 1 < len(matches) else len(lines)
                end_ln = min(len(lines), ln + 26, max(ln, next_ln))
                body_win = "\n".join(lines[ln - 1 : end_ln])

                domain_files.setdefault(dom, set()).add(rel)
                domain_symbols.setdefault(dom, set()).add(fn_name)
                has_auth = any(tok in body_win for tok in _GO_AUTH_TOKENS)

                if has_auth:
                    mechanisms.append({
                        "domain": dom,
                        "role": "benign_guard",
                        "provenance": "code-mechanism",
                        "title": sanitize_rg_text(f"Go 处理器 {fn_name} 已从上下文提取并校验调用方身份"),
                        "statement": sanitize_rg_text(
                            f"{Path(rel).name} 中的 {fn_name} 处理器在访问业务资源前从请求上下文读取并核验了用户或租户身份。"
                        ),
                        "evidence": f"{rel}:{ln}-{end_ln}",
                        "file": rel,
                        "line_start": ln,
                        "line_end": end_ln,
                    })
                elif fn_name.startswith(("Create", "Update", "Delete", "Remove", "Approve", "Set", "Grant", "Reset")):
                    gap_seeds.append({
                        "domain": dom,
                        "attack_class": "auth_bypass",
                        "title": sanitize_rg_text(f"Go 写操作处理器 {fn_name} 函数体内未见内联租户或角色归属校验"),
                        "statement": sanitize_rg_text(
                            f"{Path(rel).name} 中的 {fn_name} 执行状态修改动作，函数窗口内未检索到调用方身份或资源归属比对，需核实上游路由中间件门禁。"
                        ),
                        "evidence": f"{rel}:{ln}-{end_ln}",
                        "file": rel,
                        "line_start": ln,
                        "line_end": end_ln,
                    })

        if not domain_files and files:
            for rel in files[:20]:
                pkg_dir = Path(rel).parent.name or Path(rel).stem
                domain_files.setdefault(slugify_domain(pkg_dir), set()).add(rel)

        subsystems = [
            {
                "domain": dom,
                "path_globs": sorted({f"*{Path(f).parent.name}/*" if Path(f).parent.name else f"*{Path(f).stem}*" for f in list(fset)[:6]}),
                "symbols": sorted(domain_symbols.get(dom, set()))[:10],
                "entry_files": sorted(fset)[:10],
                "entry_count": len(fset),
            }
            for dom, fset in sorted(domain_files.items())
        ]
        return PluginScanReport(
            plugin_id=self.plugin_id,
            plugin_title=self.title,
            repo_root=str(root),
            match_score=85,
            recommended_extends="core",
            default_domain="api-authz",
            languages=["go"],
            subsystems=subsystems,
            mechanisms=mechanisms[:12],
            gap_seeds=gap_seeds[:12],
            stats={
                "go_files": len(files),
                "guarded_handlers": len(mechanisms),
                "unguarded_mutating_handlers": len(gap_seeds),
            },
        )


class GenericFallbackPlugin:
    """Universal directory & route clustering fallback plugin for Python, Rust, TypeScript, C, etc."""

    plugin_id = "generic-fallback"
    title = "Generic Multi-Language Directory & Endpoint Probe"
    description = "Clusters repository source directories into routing domains for Python, TypeScript, Rust, C/C++, or mixed repositories."
    recommended_extends = "core"

    def detect(self, repo_root: Path, rel_files: list[str]) -> int:
        return 15 if rel_files else 0

    def scan(self, repo_root: Path, rel_files: list[str] | None = None) -> PluginScanReport:
        root = Path(repo_root).resolve()
        files = rel_files or collect_repo_files(root)
        code_exts = (".py", ".rs", ".ts", ".tsx", ".js", ".c", ".cpp", ".cc", ".java", ".go", ".rb", ".php")
        code_files = [f for f in files if f.endswith(code_exts)] or files[:50]

        ext_counts: dict[str, int] = {}
        domain_files: dict[str, set[str]] = {}
        for rel in code_files:
            ext = Path(rel).suffix.lstrip(".") or "text"
            ext_counts[ext] = ext_counts.get(ext, 0) + 1
            parts = Path(rel).parts
            bucket = parts[1] if len(parts) >= 3 and parts[0] in ("src", "app", "lib", "pkg", "services", "modules") else (
                parts[0] if len(parts) >= 2 else Path(rel).stem
            )
            dom = slugify_domain(bucket)
            domain_files.setdefault(dom, set()).add(rel)

        subsystems = [
            {
                "domain": dom,
                "path_globs": [f"*{dom.replace('-', '_')}*", f"*{dom}*"],
                "symbols": [],
                "entry_files": sorted(fset)[:8],
                "entry_count": len(fset),
            }
            for dom, fset in sorted(domain_files.items(), key=lambda kv: (-len(kv[1]), kv[0]))[:12]
        ]
        langs = [k for k, _ in sorted(ext_counts.items(), key=lambda kv: -kv[1])[:3]]
        return PluginScanReport(
            plugin_id=self.plugin_id,
            plugin_title=self.title,
            repo_root=str(root),
            match_score=15,
            recommended_extends="core",
            default_domain="core-authz",
            languages=langs,
            subsystems=subsystems,
            mechanisms=[],
            gap_seeds=[],
            stats={"total_code_files": len(code_files), "by_extension": ext_counts},
        )


def register_builtin_plugins() -> None:
    for cls in (OhosCppSaPlugin, JavaServicePlugin, GoServicePlugin, GenericFallbackPlugin):
        DEFAULT_SCANNER_REGISTRY.register(cls())


register_builtin_plugins()
