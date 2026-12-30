"""Zero-dependency pure-Python static mechanism probe for OpenHarmony C/C++ SA repositories.

Supports both table-driven Stub architectures (e.g. communication_bluetooth STUB_FUNC / CHECK_PERM)
and verifier-class / switch-driven Stub architectures (e.g. graphic_graphic_2d Rosen
RSInterfaceCodeAccessVerifier + OnRemoteRequest + ExtractPid/remotePid_ ownership checks).
"""

from __future__ import annotations

import re
from pathlib import Path
from typing import Any


_STUB_MAP_ENTRY_RE = re.compile(
    r"memberFuncMap_\[([^\]]+)\]\s*=\s*\{\s*([^,]+),\s*(CHECK_PERM\([^;]+?\)|nullptr|[A-Za-z0-9_:()]+)\s*\}",
    re.S,
)
_STUB_FUNC_MACRO_RE = re.compile(
    r"STUB_FUNC\(\s*([A-Z0-9_]+)\s*,\s*([A-Za-z0-9_]+)\s*,\s*(CHECK_PERM\(.*?\)\)|CHECK_PERM\([^)]*\)|nullptr)\s*\)",
    re.S,
)
_CHECK_PERM_ARGS_RE = re.compile(
    r"CHECK_PERM\(\s*(true|false)\s*,\s*(\{[^}]*\})\s*,\s*(\{[^}]*\})\s*\)",
    re.S,
)
_VERIFIER_UNPRIV_BLOCK_RE = re.compile(
    r"((?:case\s+static_cast<CodeUnderlyingType>\(CodeEnumType::[A-Z0-9_]+\):\s*)+)\{\s*hasPermission\s*=\s*true;",
)
_VERIFIER_SYSCALL_RE = re.compile(
    r"CodeEnumType::([A-Z0-9_]+)\)\s*:\s*\{\s*hasPermission\s*=\s*IsSystemCalling",
)
_METHOD_DEF_RE = re.compile(
    r"(?:^|\n)([A-Za-z_][\w:<>,*&\s]{0,80}?)\b([A-Za-z_]\w*)::([A-Za-z_]\w*)\s*\(([^)]*)\)\s*(?:const\s*)?(?:override\s*)?\{",
)
_INLINE_OVERRIDE_RE = re.compile(
    r"\bvoid\s+(On[A-Za-z0-9_]+)\s*\(([^)]*)\)\s*override\s*\{",
)

_SKIP_PARTS = {"test", "tests", "unittest", "fuzztest", "benchmark", "targetRepo_DepeFiles"}


def _is_skipped(rel_posix: str) -> bool:
    parts = set(rel_posix.split("/"))
    return bool(parts & _SKIP_PARTS) or rel_posix.endswith("_test.cpp")


def _extract_brace_body(text: str, open_brace_idx: int) -> tuple[str, int]:
    depth = 0
    i = open_brace_idx
    n = len(text)
    while i < n:
        ch = text[i]
        if ch == "{":
            depth += 1
        elif ch == "}":
            depth -= 1
            if depth == 0:
                return text[open_brace_idx : i + 1], text.count("\n", 0, open_brace_idx) + 1
        i += 1
    return text[open_brace_idx:], text.count("\n", 0, open_brace_idx) + 1


class OhosCppScanner:
    """Fast static probe for OpenHarmony C/C++ System Ability repositories."""

    def __init__(self, repo_root: str | Path) -> None:
        self.repo_root = Path(repo_root).resolve()

    def _rel(self, path: Path) -> str:
        return path.resolve().relative_to(self.repo_root).as_posix()

    def scan_access_verifiers(self) -> dict[str, Any]:
        """Scan *access_verifier*.cpp files (e.g. Rosen IPC security verifiers)."""
        verifier_files = [
            p for p in sorted(self.repo_root.glob("**/*access_verifier*.cpp"))
            if not _is_skipped(self._rel(p))
        ]
        verifiers: list[dict[str, Any]] = []
        unpriv_total = 0
        sys_total = 0
        for vf in verifier_files:
            rel = self._rel(vf)
            src = vf.read_text(encoding="utf-8", errors="replace")
            unpriv_codes: list[str] = []
            for m in _VERIFIER_UNPRIV_BLOCK_RE.finditer(src):
                unpriv_codes.extend(re.findall(r"CodeEnumType::([A-Z0-9_]+)", m.group(1)))
            sys_codes = _VERIFIER_SYSCALL_RE.findall(src)
            unpriv_total += len(unpriv_codes)
            sys_total += len(sys_codes)
            verifiers.append({
                "file": rel,
                "system_calling_codes_count": len(sys_codes),
                "unprivileged_codes_count": len(unpriv_codes),
                "unprivileged_codes": unpriv_codes,
            })
        return {
            "total_verifiers": len(verifiers),
            "total_system_calling_codes": sys_total,
            "total_unprivileged_codes": unpriv_total,
            "verifiers": verifiers,
        }

    def scan_stubs(self) -> dict[str, Any]:
        """Scan all *_stub.cpp files for IPC permission table or verifier coverage."""
        bt_stubs = sorted(self.repo_root.glob("services/**/ipc/src/*_stub.cpp"))
        is_bt_layout = bool(bt_stubs)
        stub_files = bt_stubs if is_bt_layout else [
            p for p in sorted(self.repo_root.glob("**/*_stub.cpp"))
            if not _is_skipped(self._rel(p))
        ]

        stubs_summary: list[dict[str, Any]] = []
        unprotected_entries: list[dict[str, Any]] = []
        stubs_without_macro: list[dict[str, Any]] = []

        for sf in stub_files:
            rel = self._rel(sf)
            if _is_skipped(rel):
                continue
            src = sf.read_text(encoding="utf-8", errors="replace")
            uses_macro = (
                "CHECK_PERMISSION_AND_EXECUTE_FUNC_RETURN" in src
                or "IsInterfaceCodeAccessible" in src
            )
            uses_verify = (
                "VerifyPermission" in src
                or "VerifyMultiPermissions" in src
                or "CheckCallingPermission" in src
            )
            entries = list(_STUB_MAP_ENTRY_RE.finditer(src)) or list(_STUB_FUNC_MACRO_RE.finditer(src))

            total_cmds = len(entries) or len(re.findall(r"\bcase\s+(?:static_cast<[^>]+>\()?([A-Za-z0-9_:]+)", src))
            sys_api_cmds = 0
            perm_cmds = 0
            no_perm_cmds: list[dict[str, Any]] = []

            for m in entries:
                cmd_code = m.group(1).strip()
                handler = m.group(2).strip()
                perm_expr = m.group(3).strip()
                line_no = src.count("\n", 0, m.start()) + 1

                pm = _CHECK_PERM_ARGS_RE.search(perm_expr)
                if pm:
                    is_sys = pm.group(1) == "true"
                    api9 = pm.group(2).strip("{ \n\t}")
                    api10 = pm.group(3).strip("{ \n\t}")
                    if is_sys:
                        sys_api_cmds += 1
                    if api9 or api10 or is_sys:
                        perm_cmds += 1
                    else:
                        item = {
                            "file": rel,
                            "line": line_no,
                            "cmd": cmd_code,
                            "handler": handler,
                            "reason": "CHECK_PERM(false, {}, {}) allows any caller with zero permissions",
                        }
                        no_perm_cmds.append(item)
                        unprotected_entries.append(item)
                elif perm_expr == "nullptr":
                    item = {
                        "file": rel,
                        "line": line_no,
                        "cmd": cmd_code,
                        "handler": handler,
                        "reason": "permission item is nullptr",
                    }
                    no_perm_cmds.append(item)
                    unprotected_entries.append(item)

            if not uses_macro:
                stubs_without_macro.append({
                    "file": rel,
                    "uses_manual_verify": uses_verify,
                    "mapped_commands": total_cmds,
                })

            stubs_summary.append({
                "file": rel,
                "uses_perm_macro": uses_macro,
                "uses_manual_verify": uses_verify,
                "checks_interface_token": "ReadInterfaceToken" in src or uses_macro,
                "extract_pid_checks": src.count("ExtractPid") + src.count("IsValidCallingPid"),
                "total_commands": total_cmds,
                "system_api_commands": sys_api_cmds,
                "permission_guarded_commands": perm_cmds,
                "zero_permission_commands": len(no_perm_cmds),
                "zero_permission_examples": no_perm_cmds[:5],
            })

        return {
            "total_stubs": len(stubs_summary),
            "stubs_without_standard_macro": stubs_without_macro,
            "zero_permission_ipc_entries": unprotected_entries,
            "access_verifiers": self.scan_access_verifiers(),
            "stubs": stubs_summary,
        }

    def scan_servers(self) -> dict[str, Any]:
        """Scan Server / Connection implementations for handle checks, callbacks & lifecycle."""
        server_files = sorted(self.repo_root.glob("services/**/server/src/*_server.cpp"))
        header_files = sorted(self.repo_root.glob("services/**/server/src/*.h"))
        if not server_files:
            server_files = [
                p for p in sorted(self.repo_root.glob("**/*.cpp"))
                if not _is_skipped(self._rel(p))
                and not p.name.endswith(("_stub.cpp", "_proxy.cpp"))
                and any(k in p.name for k in ("_connection", "_server", "_service", "distributor", "main_thread"))
            ]
            header_files = [
                p for p in sorted(self.repo_root.glob("**/*.h"))
                if not _is_skipped(self._rel(p))
                and any(k in p.name for k in ("_connection", "_server", "container", "callback"))
            ]

        handle_methods_without_caller_check: list[dict[str, Any]] = []
        handle_methods_with_caller_check: list[dict[str, Any]] = []
        mac_translation_sites: list[dict[str, Any]] = []
        async_callback_ipcskeleton_misuse: list[dict[str, Any]] = []
        callback_nullcheck_inconsistencies: list[dict[str, Any]] = []
        lock_held_remote_callbacks: list[dict[str, Any]] = []
        lifecycle_death_handlers: list[dict[str, Any]] = []
        wptr_direct_deref: list[dict[str, Any]] = []

        for hf in header_files:
            rel = self._rel(hf)
            src = hf.read_text(encoding="utf-8", errors="replace")
            if "wptr<" in src:
                for m in re.finditer(r"\b(\w*remote\w*)\s*->\s*(AddDeathRecipient|RemoveDeathRecipient)", src):
                    line_no = src.count("\n", 0, m.start()) + 1
                    wptr_direct_deref.append({
                        "file": rel,
                        "line": line_no,
                        "expression": m.group(0),
                        "note": "wptr<IRemoteObject> dereferenced via operator-> without promote() null check",
                    })

        for sf in server_files:
            rel = self._rel(sf)
            src = sf.read_text(encoding="utf-8", errors="replace")

            for m in re.finditer(r"\b(GetDeviceRealAddr|IsUseRealAddr|GetVirtualAddrByRealAddr)\b", src):
                line_no = src.count("\n", 0, m.start()) + 1
                snippet = src[max(0, m.start() - 120) : min(len(src), m.end() + 260)]
                only_checks_no_exist = (
                    m.group(1) == "GetDeviceRealAddr"
                    and "RET_NO_EXIST" in snippet
                    and "!= BT_NO_ERROR" not in snippet
                    and "!= RET_NO_ERROR" not in snippet
                )
                mac_translation_sites.append({
                    "file": rel,
                    "line": line_no,
                    "api": m.group(1),
                    "partial_error_check_only_ret_no_exist": only_checks_no_exist,
                })

            for m in re.finditer(r"\bOnRemoteDied\s*\(", src):
                line_no = src.count("\n", 0, m.start()) + 1
                lifecycle_death_handlers.append({"file": rel, "line": line_no})

            on_methods_checked: list[tuple[str, int]] = []
            on_methods_unchecked: list[tuple[str, int]] = []
            for m in _INLINE_OVERRIDE_RE.finditer(src):
                mname = m.group(1)
                brace_idx = m.end() - 1
                body, line_no = _extract_brace_body(src, brace_idx)
                if "IPCSkeleton::GetCalling" in body:
                    async_callback_ipcskeleton_misuse.append({
                        "file": rel,
                        "line": line_no,
                        "callback": mname,
                    })
                if "callback_->" in body:
                    if "callback_ == nullptr" in body or "!callback_" in body or "callback_ != nullptr" in body:
                        on_methods_checked.append((mname, line_no))
                    else:
                        on_methods_unchecked.append((mname, line_no))
                    if "lock_guard" in body or "unique_lock" in body:
                        lock_held_remote_callbacks.append({
                            "file": rel,
                            "line": line_no,
                            "method": mname,
                        })

            if on_methods_checked and on_methods_unchecked:
                callback_nullcheck_inconsistencies.append({
                    "file": rel,
                    "null_checked_callbacks": on_methods_checked,
                    "unchecked_callbacks": on_methods_unchecked,
                })

            for m in _METHOD_DEF_RE.finditer(src):
                cls_name = m.group(2)
                fn_name = m.group(3)
                params = m.group(4)
                if not (cls_name.endswith("Server") or cls_name.endswith("Connection")):
                    continue
                if not re.search(r"\b(appId|scannerId|clientId|serverId|advertiserHandle|fd|nodeId|screenId|NodeId|ScreenId)\b", params):
                    continue
                brace_idx = m.end() - 1
                body, line_no = _extract_brace_body(src, brace_idx)
                checks_caller = any(
                    kw in body
                    for kw in (
                        "GetCallingUid",
                        "GetCallingPid",
                        "GetCallingTokenID",
                        "GetCallingFullTokenID",
                        "IsSystemHap",
                        "IsSystemCalling",
                        "VerifyPermission",
                        "ExtractPid",
                        "remotePid_",
                        "IsListenerIdOwnedByRemote",
                    )
                )
                rec = {
                    "file": rel,
                    "line": line_no,
                    "class": cls_name,
                    "method": fn_name,
                    "params": " ".join(params.split()),
                }
                if checks_caller:
                    handle_methods_with_caller_check.append(rec)
                else:
                    handle_methods_without_caller_check.append(rec)

        return {
            "total_servers": len(server_files),
            "handle_methods_with_caller_check_count": len(handle_methods_with_caller_check),
            "handle_methods_without_caller_check_count": len(handle_methods_without_caller_check),
            "handle_methods_with_caller_check": handle_methods_with_caller_check,
            "handle_methods_without_caller_check": handle_methods_without_caller_check,
            "mac_translation_sites": mac_translation_sites,
            "async_callback_ipcskeleton_misuse": async_callback_ipcskeleton_misuse,
            "callback_nullcheck_inconsistencies": callback_nullcheck_inconsistencies,
            "lock_held_remote_callbacks": lock_held_remote_callbacks,
            "lifecycle_death_handlers_count": len(lifecycle_death_handlers),
            "lifecycle_death_handlers": lifecycle_death_handlers,
            "wptr_direct_deref": wptr_direct_deref,
        }

    def scan_parcels(self) -> dict[str, Any]:
        """Scan parcel Unmarshalling implementations for loop bounds checks."""
        parcel_files = sorted(self.repo_root.glob("frameworks/**/ipc/parcel/*.cpp"))
        if not parcel_files:
            parcel_files = [
                p for p in sorted(self.repo_root.glob("**/*marshalling*.cpp"))
                if not _is_skipped(self._rel(p))
            ]
        bounded_loops: list[dict[str, Any]] = []
        unbounded_candidates: list[dict[str, Any]] = []

        loop_re = re.compile(
            r"(Read(?:Int32|Uint32))\s*\(\s*([A-Za-z_]\w*)\s*\).*?for\s*\([^;]*;\s*[A-Za-z_]\w*\s*<\s*\2\b",
            re.S,
        )
        for pf in parcel_files:
            rel = self._rel(pf)
            src = pf.read_text(encoding="utf-8", errors="replace")
            for m in loop_re.finditer(src):
                span_text = m.group(0)
                if len(span_text) > 600:
                    continue
                var_name = m.group(2)
                line_no = src.count("\n", 0, m.start()) + 1
                has_bound = bool(
                    re.search(rf"\b{re.escape(var_name)}\s*(?:>|>=)\s*[A-Z0-9_]+", span_text)
                    or "MAX_" in span_text
                    or "< 0" in span_text
                )
                entry = {"file": rel, "line": line_no, "length_var": var_name}
                if has_bound:
                    bounded_loops.append(entry)
                else:
                    unbounded_candidates.append(entry)

        return {
            "total_parcel_files": len(parcel_files),
            "bounded_unmarshalling_loops": len(bounded_loops),
            "unbounded_loop_candidates": unbounded_candidates,
            "bounded_examples": bounded_loops[:10],
        }

    def scan_repository(self) -> dict[str, Any]:
        return {
            "repo_root": str(self.repo_root),
            "stubs": self.scan_stubs(),
            "servers": self.scan_servers(),
            "parcels": self.scan_parcels(),
        }
