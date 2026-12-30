"""Declarative YAML Regex Custom Probe Engine (`YamlRegexScannerPlugin`).

Allows security engineers to define custom domain mechanism & business-invariant gap probes
for ANY language or internal framework using a 15-30 line YAML file (zero Python required).

Supported YAML schema:
```yaml
probe_id: custom-reimburse-approval
title: "报销审批业务不变量探针"
recommended_extends: core
default_domain: approval-authz
languages: [python, java, go]
file_globs: ["**/*.py", "**/*.java", "**/*.go"]
detect_any_globs: ["*approv*", "*reimburs*"]
rules:
  - id: self-approval-guard
    kind: guard              # 'guard' | 'mechanism' | 'gap'
    domain: approval-authz
    file_glob: "**/*"
    match_regex: "def\\s+(approve_\\w+)\\s*\\("
    window_lines: 25
    must_contain_any: ["applicant_id != approver_id", "check_not_self"]
    title: "审批接口 {symbol} 已强制执行申请人与审批人互斥核验"
    statement: "接口 {symbol} 在变更审批单状态前已核验申请人与审批人身份不得相同。"
  - id: self-approval-gap
    kind: gap
    domain: approval-authz
    attack_class: business_logic
    file_glob: "**/*"
    match_regex: "def\\s+(approve_\\w+)\\s*\\("
    window_lines: 25
    must_not_contain_any: ["applicant_id != approver_id", "check_not_self"]
    title: "审批接口 {symbol} 未检索到申请人与审批人分离校验"
    statement: "接口 {symbol} 处理审批通过逻辑时未见申请人与审批人互斥核验，需排查自申自批缺陷。"
```
"""

from __future__ import annotations

import fnmatch
import re
from pathlib import Path
from typing import Any

import yaml

from .base import (
    PluginScanReport,
    collect_repo_files,
    sanitize_rg_text,
    slugify_domain,
)


def _strip_line_comments(text: str) -> str:
    """Strip single-line `#` and `//` comments so TODO comments never fake a security guard."""
    out: list[str] = []
    for ln in text.splitlines():
        s = ln.lstrip()
        if s.startswith(("#", "//", "*", "/*")):
            continue
        # Strip trailing `// ...` or ` # ...`
        ln = re.sub(r"//.*$", "", ln)
        ln = re.sub(r"\s+#.*$", "", ln)
        out.append(ln)
    return "\n".join(out)
def _match_any_glob(rel_posix: str, globs: list[str]) -> bool:
    basename = rel_posix.rsplit("/", 1)[-1]
    for g in globs:
        if fnmatch.fnmatch(rel_posix, g) or fnmatch.fnmatch(basename, g):
            return True
    return False


class YamlRegexScannerPlugin:
    """Zero-code custom regex + window-predicate ScannerPlugin loaded from a YAML spec."""

    def __init__(self, spec: dict[str, Any], source_path: str | Path | None = None) -> None:
        raw_id = str(spec.get("probe_id") or spec.get("id") or "yaml-custom").strip()
        self.plugin_id = raw_id if raw_id.startswith("yaml:") else f"yaml:{raw_id}"
        self.title = str(spec.get("title") or f"Custom YAML Probe ({raw_id})")
        self.description = str(spec.get("description") or f"Declarative YAML probe from {source_path or 'spec'}")
        self.recommended_extends = str(spec.get("recommended_extends") or "core")
        self.default_domain = slugify_domain(str(spec.get("default_domain") or "business-logic"))
        self.languages = [str(x) for x in (spec.get("languages") or ["custom"])]
        self.file_globs = [str(g) for g in (spec.get("file_globs") or ["**/*.*"])]
        self.detect_any_globs = [str(g) for g in (spec.get("detect_any_globs") or [])]
        self.rules = list(spec.get("rules") or [])
        self.source_path = str(source_path) if source_path else ""

    @classmethod
    def from_yaml(cls, yaml_path: str | Path) -> "YamlRegexScannerPlugin":
        p = Path(yaml_path).resolve()
        data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
        if not isinstance(data, dict) or not isinstance(data.get("rules"), list):
            raise ValueError(f"Invalid custom probe YAML (must contain `rules:` list): {p}")
        return cls(data, source_path=p)

    def detect(self, repo_root: Path, rel_files: list[str]) -> int:
        if self.detect_any_globs:
            if any(_match_any_glob(f, self.detect_any_globs) for f in rel_files):
                return 95
            return 0
        if any(_match_any_glob(f, self.file_globs) for f in rel_files):
            return 60
        return 0

    def scan(self, repo_root: Path, rel_files: list[str] | None = None) -> PluginScanReport:
        root = Path(repo_root).resolve()
        files = rel_files if rel_files is not None else collect_repo_files(root)
        candidate_files = [f for f in files if _match_any_glob(f, self.file_globs)]

        compiled_rules = []
        for idx, r in enumerate(self.rules):
            if not isinstance(r, dict) or not r.get("match_regex"):
                continue
            flags = re.M | (re.I if r.get("ignore_case") else 0)
            compiled_rules.append((idx, r, re.compile(str(r["match_regex"]), flags)))

        mechanisms: list[dict[str, Any]] = []
        gap_seeds: list[dict[str, Any]] = []
        domain_files: dict[str, set[str]] = {}
        domain_symbols: dict[str, set[str]] = {}
        rule_hit_counts: dict[str, int] = {}

        for rel in candidate_files:
            full = root / rel
            try:
                src = full.read_text(encoding="utf-8", errors="replace")
            except OSError:
                continue
            lines = src.splitlines()
            if not lines:
                continue

            for idx, rule, cre in compiled_rules:
                r_glob = rule.get("file_glob")
                if r_glob and not _match_any_glob(rel, [str(r_glob)]):
                    continue
                rid = str(rule.get("id") or f"rule_{idx+1}")
                rkind = str(rule.get("kind") or "gap").strip().lower()
                dom = slugify_domain(str(rule.get("domain") or self.default_domain))
                win = max(1, int(rule.get("window_lines") or 25))
                before_win = max(0, int(rule.get("before_lines") or 2))
                must_any = [str(x) for x in (rule.get("must_contain_any") or [])]
                must_all = [str(x) for x in (rule.get("must_contain_all") or [])]
                must_not = [str(x) for x in (rule.get("must_not_contain_any") or [])]

                matches = list(cre.finditer(src))
                for m_i, m in enumerate(matches):
                    line_start = src.count("\n", 0, m.start()) + 1
                    next_match_line = (
                        src.count("\n", 0, matches[m_i + 1].start())
                        if m_i + 1 < len(matches)
                        else len(lines)
                    )
                    w_start = max(1, line_start - before_win)
                    w_end = min(len(lines), line_start + win - 1, max(line_start, next_match_line))
                    raw_window = "\n".join(lines[w_start - 1 : w_end])
                    window_text = raw_window if rule.get("include_comments") else _strip_line_comments(raw_window)

                    if must_any and not any(tok in window_text for tok in must_any):
                        continue
                    if must_all and not all(tok in window_text for tok in must_all):
                        continue
                    if must_not and any(tok in window_text for tok in must_not):
                        continue

                    symbol = (m.group(1) if m.lastindex and m.lastindex >= 1 else m.group(0)).strip()
                    symbol_clean = re.sub(r"\s+", " ", symbol)[:48]
                    fname = rel.rsplit("/", 1)[-1]
                    ctx = {
                        "symbol": symbol_clean,
                        "file": rel,
                        "basename": fname,
                        "line": line_start,
                        "domain": dom,
                    }
                    raw_title = str(rule.get("title") or f"{fname} 命中规则 {rid} ({symbol_clean})")
                    raw_stmt = str(rule.get("statement") or f"{fname} 中的 {symbol_clean} 命中自定义探针规则 {rid}。")
                    try:
                        fmt_title = raw_title.format(**ctx)
                    except KeyError:
                        fmt_title = raw_title
                    try:
                        fmt_stmt = raw_stmt.format(**ctx)
                    except KeyError:
                        fmt_stmt = raw_stmt

                    ev = f"{rel}:{line_start}-{w_end}"
                    rule_hit_counts[rid] = rule_hit_counts.get(rid, 0) + 1
                    domain_files.setdefault(dom, set()).add(rel)
                    if re.match(r"^[A-Za-z_][A-Za-z0-9_]*$", symbol_clean):
                        domain_symbols.setdefault(dom, set()).add(symbol_clean)

                    if rkind in ("guard", "benign_guard", "mechanism", "fact"):
                        mechanisms.append({
                            "rule_id": rid,
                            "domain": dom,
                            "role": "benign_guard" if rkind in ("guard", "benign_guard") else None,
                            "provenance": str(rule.get("provenance") or "code-mechanism"),
                            "title": sanitize_rg_text(fmt_title),
                            "statement": sanitize_rg_text(fmt_stmt),
                            "evidence": ev,
                            "file": rel,
                            "line_start": line_start,
                            "line_end": w_end,
                        })
                    else:
                        gap_seeds.append({
                            "rule_id": rid,
                            "domain": dom,
                            "attack_class": str(rule.get("attack_class") or "business_logic"),
                            "title": sanitize_rg_text(fmt_title),
                            "statement": sanitize_rg_text(fmt_stmt),
                            "evidence": ev,
                            "file": rel,
                            "line_start": line_start,
                            "line_end": w_end,
                            "symbol": symbol_clean,
                        })

        subsystems: list[dict[str, Any]] = []
        for dom, fset in sorted(domain_files.items()):
            globs = sorted({f"*{Path(f).stem}*" for f in list(fset)[:6]})
            subsystems.append({
                "domain": dom,
                "path_globs": globs or [f"*{dom}*"],
                "symbols": sorted(domain_symbols.get(dom, set()))[:12],
                "entry_files": sorted(fset)[:10],
                "entry_count": len(fset),
            })

        return PluginScanReport(
            plugin_id=self.plugin_id,
            plugin_title=self.title,
            repo_root=str(root),
            match_score=100,
            recommended_extends=self.recommended_extends,
            default_domain=self.default_domain,
            languages=self.languages,
            subsystems=subsystems,
            mechanisms=mechanisms,
            gap_seeds=gap_seeds,
            stats={
                "scanned_files": len(candidate_files),
                "rules_loaded": len(compiled_rules),
                "mechanisms_found": len(mechanisms),
                "gap_seeds_found": len(gap_seeds),
                "hits_by_rule": rule_hit_counts,
            },
            raw={"probe_source": self.source_path},
        )
