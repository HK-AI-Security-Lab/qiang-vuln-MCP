"""Universal AuditFeedbackEvent protocol + TheHive & OASIS SARIF v2.1.0 adapters.

Decouples `rgraph distill` from any single audit pipeline:
  1. `AuditFeedbackEvent`: canonical schema representing audit findings (`finding`),
     triaged false-positive rejections (`validation_verdict` with `verdict='rejected'`),
     and unresolved architectural boundary questions (`unresolved_gap`).
  2. `SarifAdapter`: ingests OASIS SARIF v2.1.0 outputs from CodeQL, Semgrep, Clang-Tidy,
     Infer, SonarQube, or GitHub Code Scanning:
       - `codeFlows` / `error` / `warning` results -> `finding` events
       - `suppressions` (`inSource` / `external`) or `properties.verdict='false_positive'` ->
         `validation_verdict(rejected)` events (automatically distilled into `benign_guard` shields!)
       - `toolExecutionNotifications` / `properties.missing_preconditions` -> `unresolved_gap` events
  3. `TheHiveAdapter`: ingests TheHive single-trial (`ab_results.json`), multi-trial
     (`multi_ab_results.json`), and raw `runs/` JSONL artifacts with 100% parity.
  4. `StandardEventsAdapter`: ingests canonical `AuditFeedbackEvent` `.json` or `.jsonl` streams.
"""

from __future__ import annotations

import glob
import json
import urllib.parse
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any, Iterable


@dataclass
class AuditFeedbackEvent:
    """Canonical pipeline-agnostic audit feedback event consumed by `rgraph distill`."""

    event_id: str
    source_tool: str
    event_kind: str  # 'finding' | 'validation_verdict' | 'unresolved_gap'
    trial_id: str = "run_1"
    unit_id: str = ""
    file: str = ""
    line_start: int = 0
    line_end: int = 0
    vuln_class: str = ""
    severity: str = "medium"
    confidence: float = 0.75
    evidence_level: str = "source_to_sink"
    verdict: str = ""  # '' | 'confirmed' | 'rejected' | 'needs_more_info'
    title: str = ""
    description: str = ""
    code_snippet: str = ""
    unresolved_reason: str = ""

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)

    @classmethod
    def from_dict(cls, raw: dict[str, Any]) -> "AuditFeedbackEvent":
        known = cls.__dataclass_fields__.keys()
        filtered = {k: v for k, v in raw.items() if k in known}
        filtered.setdefault("event_id", f"ev_{ abs(hash(json.dumps(raw, sort_keys=True, default=str))) % 10**8 }")
        filtered.setdefault("source_tool", "custom")
        filtered.setdefault("event_kind", "finding")
        return cls(**filtered)


def _clean_sarif_uri(uri: str | None) -> str:
    if not uri:
        return ""
    s = urllib.parse.unquote(str(uri)).strip()
    for pfx in ("file:///", "file://", "%SRCROOT%/", "%srcroot%/"):
        if s.startswith(pfx):
            s = s[len(pfx) :]
    return s.replace("\\", "/").lstrip("./")


def parse_sarif_events(
    sarif_data: dict[str, Any],
    *,
    default_trial_prefix: str = "sarif_run",
) -> list[AuditFeedbackEvent]:
    """Convert OASIS SARIF v2.1.0 JSON into canonical `AuditFeedbackEvent` objects."""
    events: list[AuditFeedbackEvent] = []
    runs = sarif_data.get("runs") or []
    level_to_sev = {"error": "high", "warning": "medium", "note": "low", "none": "low"}

    for r_idx, run in enumerate(runs):
        if not isinstance(run, dict):
            continue
        driver = ((run.get("tool") or {}).get("driver") or {})
        tool_name = str(driver.get("name") or "sarif-tool")
        auto_id = str((run.get("automationDetails") or {}).get("id") or "").strip()
        trial_id = auto_id or f"{default_trial_prefix}_{r_idx + 1}"

        # Build rule metadata index
        rules_meta: dict[str, dict[str, Any]] = {}
        for r_obj in driver.get("rules") or []:
            if isinstance(r_obj, dict) and r_obj.get("id"):
                rules_meta[str(r_obj["id"])] = r_obj
        for ext in (run.get("tool") or {}).get("extensions") or []:
            if isinstance(ext, dict):
                for r_obj in ext.get("rules") or []:
                    if isinstance(r_obj, dict) and r_obj.get("id"):
                        rules_meta.setdefault(str(r_obj["id"]), r_obj)

        for res_idx, res in enumerate(run.get("results") or []):
            if not isinstance(res, dict):
                continue
            rule_id = str(res.get("ruleId") or "sarif-rule")
            rmeta = rules_meta.get(rule_id) or {}
            msg_obj = res.get("message")
            msg_txt = (
                str(msg_obj.get("text") or msg_obj.get("markdown") or "")
                if isinstance(msg_obj, dict)
                else str(msg_obj or "")
            ).strip()
            rule_short = str(((rmeta.get("shortDescription") or {}).get("text")) or "").strip()

            # Physical location extraction
            rel_file = ""
            ls = le = 0
            snippet = ""
            locs = res.get("locations") or []
            if locs and isinstance(locs[0], dict):
                phys = locs[0].get("physicalLocation") or {}
                art = phys.get("artifactLocation") or {}
                rel_file = _clean_sarif_uri(art.get("uri"))
                reg = phys.get("region") or {}
                ls = int(reg.get("startLine") or 0)
                le = int(reg.get("endLine") or ls)
                snip_obj = reg.get("snippet") or (phys.get("contextRegion") or {}).get("snippet") or {}
                if isinstance(snip_obj, dict):
                    snippet = str(snip_obj.get("text") or "")

            has_code_flow = bool(res.get("codeFlows"))
            if not snippet and has_code_flow:
                # Try extracting sink snippet from last threadFlow location
                try:
                    tfls = res["codeFlows"][0]["threadFlows"][0]["locations"]
                    sink_reg = tfls[-1]["location"]["physicalLocation"]["region"]
                    snippet = str((sink_reg.get("snippet") or {}).get("text") or "")
                except (KeyError, IndexError, TypeError):
                    pass

            level = str(
                res.get("level")
                or ((rmeta.get("defaultConfiguration") or {}).get("level"))
                or "warning"
            ).lower()
            sev = level_to_sev.get(level, "medium")
            props = res.get("properties") if isinstance(res.get("properties"), dict) else {}

            # 1. Check SARIF Suppressions / FP Triage -> turns into `validation_verdict(rejected)`!
            supps = [
                s for s in (res.get("suppressions") or [])
                if isinstance(s, dict) and str(s.get("status") or "accepted").lower() in ("accepted", "")
            ]
            prop_verdict = str(props.get("verdict") or "").lower()
            if supps or prop_verdict in ("rejected", "false_positive", "benign_guard"):
                just = str((supps[0].get("justification") if supps else "") or props.get("justification") or msg_txt)
                events.append(AuditFeedbackEvent(
                    event_id=f"sarif_{r_idx+1}_{res_idx+1}",
                    source_tool=f"sarif:{tool_name}",
                    event_kind="validation_verdict",
                    trial_id=trial_id,
                    unit_id=rule_id,
                    file=rel_file,
                    line_start=ls,
                    line_end=le,
                    vuln_class=rule_id,
                    severity=sev,
                    confidence=0.90,
                    evidence_level="source_to_sink",
                    verdict="rejected",
                    title=rule_short or f"{rule_id} 误报抑制守卫",
                    description=just or msg_txt,
                    code_snippet=snippet,
                ))
            else:
                # 2. Active SARIF Finding
                if "confidence" in props:
                    conf = float(props["confidence"])
                elif has_code_flow:
                    conf = 0.85
                elif level == "error":
                    conf = 0.78
                elif level == "warning":
                    conf = 0.70
                else:
                    conf = 0.52

                ev_level = (
                    str(props["evidence_level"])
                    if props.get("evidence_level")
                    else ("source_to_sink" if (has_code_flow or level in ("error", "warning")) else "static_candidate")
                )
                events.append(AuditFeedbackEvent(
                    event_id=f"sarif_{r_idx+1}_{res_idx+1}",
                    source_tool=f"sarif:{tool_name}",
                    event_kind="finding",
                    trial_id=trial_id,
                    unit_id=rule_id,
                    file=rel_file,
                    line_start=ls,
                    line_end=le,
                    vuln_class=rule_id,
                    severity=sev,
                    confidence=conf,
                    evidence_level=ev_level,
                    title=rule_short or rule_id,
                    description=msg_txt or rule_short,
                    code_snippet=snippet,
                ))

            # 3. Optional unresolved preconditions attached in SARIF `properties`
            for mp in props.get("missing_preconditions") or props.get("unresolved_gaps") or []:
                events.append(AuditFeedbackEvent(
                    event_id=f"sarif_gap_{r_idx+1}_{res_idx+1}_{len(events)}",
                    source_tool=f"sarif:{tool_name}",
                    event_kind="unresolved_gap",
                    trial_id=trial_id,
                    unit_id=rule_id,
                    file=rel_file,
                    line_start=ls,
                    line_end=le,
                    vuln_class=rule_id,
                    unresolved_reason=str(mp),
                ))

        # Harvest SARIF invocation notifications if tagged with unresolved boundaries
        for inv_idx, inv in enumerate(run.get("invocations") or []):
            if not isinstance(inv, dict):
                continue
            for n_idx, note in enumerate(inv.get("toolExecutionNotifications") or []):
                if not isinstance(note, dict):
                    continue
                nmsg = note.get("message")
                ntxt = str(nmsg.get("text") if isinstance(nmsg, dict) else (nmsg or "")).strip()
                if not ntxt:
                    continue
                nid_desc = str(((note.get("descriptor") or {}).get("id")) or f"notif_{inv_idx}_{n_idx}")
                nfile = ""
                nlocs = note.get("locations") or []
                if nlocs and isinstance(nlocs[0], dict):
                    nfile = _clean_sarif_uri(((nlocs[0].get("physicalLocation") or {}).get("artifactLocation") or {}).get("uri"))
                events.append(AuditFeedbackEvent(
                    event_id=f"sarif_notif_{r_idx+1}_{inv_idx}_{n_idx}",
                    source_tool=f"sarif:{tool_name}",
                    event_kind="unresolved_gap",
                    trial_id=trial_id,
                    unit_id=nid_desc,
                    file=nfile,
                    unresolved_reason=ntxt,
                ))

    return events


def parse_thehive_events(
    data: dict[str, Any],
    *,
    runs_dir: Path | None = None,
) -> list[AuditFeedbackEvent]:
    """Convert TheHive `ab_results.json` / `multi_ab_results.json` + `runs/` JSONLs into `AuditFeedbackEvent`s."""
    events: list[AuditFeedbackEvent] = []
    hunt_arms: list[dict[str, Any]] = []

    if isinstance(data.get("trials"), dict):
        for tk, tv in data["trials"].items():
            if not isinstance(tv, dict):
                continue
            if isinstance(tv.get("hunt_rg"), dict):
                hunt_arms.append({**tv["hunt_rg"], "_trial": tk})
            elif isinstance(tv.get("hunt_b0"), dict):
                hunt_arms.append({**tv["hunt_b0"], "_trial": tk})
    else:
        for k in ("hunt_rg", "hunt_b0"):
            if isinstance(data.get(k), dict):
                hunt_arms.append({**data[k], "_trial": "trial_1"})

    ev_idx = 1
    for arm in hunt_arms:
        trial_lbl = str(arm.get("_trial") or "trial_1")
        for t in arm.get("tasks") or []:
            tid = str(t.get("task_id") or "hunt_task")
            for f in t.get("findings") or []:
                events.append(AuditFeedbackEvent(
                    event_id=f"thehive_f_{ev_idx}",
                    source_tool="thehive",
                    event_kind="finding",
                    trial_id=trial_lbl,
                    unit_id=tid,
                    file=str(f.get("file") or ""),
                    line_start=int(f.get("line_start") or 0),
                    line_end=int(f.get("line_end") or f.get("line_start") or 0),
                    vuln_class=str(f.get("vuln_class") or ""),
                    severity=str(f.get("severity") or "medium"),
                    confidence=float(f.get("confidence") or 0.0),
                    evidence_level=str(f.get("evidence_level") or "static_candidate"),
                    title=str(f.get("title") or ""),
                    description=str(f.get("description") or ""),
                    code_snippet=str(f.get("evidence_snippet") or ""),
                ))
                ev_idx += 1

    if runs_dir and runs_dir.exists():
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
                        events.append(AuditFeedbackEvent(
                            event_id=f"thehive_gap_{ev_idx}",
                            source_tool="thehive",
                            event_kind="unresolved_gap",
                            trial_id=trial,
                            unit_id=task_id,
                            file=str(g.get("file_or_subsystem") or ""),
                            vuln_class=str(g.get("suggested_attack_class") or ""),
                            unresolved_reason=str(g.get("reason") or ""),
                        ))
                        ev_idx += 1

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
                        events.append(AuditFeedbackEvent(
                            event_id=f"thehive_mp_{ev_idx}",
                            source_tool="thehive",
                            event_kind="unresolved_gap",
                            trial_id=trial,
                            unit_id=fid,
                            file=fid,
                            unresolved_reason=str(mp),
                        ))
                        ev_idx += 1

    return events


def parse_standard_events(raw: Any) -> list[AuditFeedbackEvent]:
    items = raw.get("events") if isinstance(raw, dict) else raw
    if not isinstance(items, list):
        raise ValueError("Standard AuditFeedbackEvent JSON must be a list or `{'events': [...]}`")
    return [AuditFeedbackEvent.from_dict(x) for x in items if isinstance(x, dict)]


def load_audit_events(
    input_path: str | Path,
    *,
    runs_dir: str | Path | None = None,
    fmt: str = "auto",
) -> tuple[str, list[AuditFeedbackEvent]]:
    """Auto-detect and load `sarif` (v2.1.0), `thehive`, or canonical `events` (`.json` / `.jsonl`)."""
    p = Path(input_path).resolve()
    eff_fmt = (fmt or "auto").strip().lower()

    if p.suffix.lower() == ".jsonl" and eff_fmt in ("auto", "events", "jsonl"):
        evs: list[AuditFeedbackEvent] = []
        for ln in p.read_text(encoding="utf-8", errors="replace").splitlines():
            s = ln.strip()
            if s:
                evs.append(AuditFeedbackEvent.from_dict(json.loads(s)))
        return "events", evs

    raw = json.loads(p.read_text(encoding="utf-8"))
    if eff_fmt == "auto":
        if isinstance(raw, list):
            eff_fmt = "events"
        elif isinstance(raw, dict):
            if "sarif" in str(raw.get("$schema") or "").lower() or (
                isinstance(raw.get("runs"), list) and str(raw.get("version") or "").startswith("2.")
            ):
                eff_fmt = "sarif"
            elif "events" in raw and isinstance(raw["events"], list):
                eff_fmt = "events"
            else:
                eff_fmt = "thehive"

    if eff_fmt == "sarif":
        return "sarif", parse_sarif_events(raw)
    if eff_fmt in ("events", "jsonl"):
        return "events", parse_standard_events(raw)

    inferred_runs = Path(runs_dir) if runs_dir else (p.parent / "runs" if (p.parent / "runs").is_dir() else None)
    return "thehive", parse_thehive_events(raw, runs_dir=inferred_runs)


def write_events_jsonl(events: Iterable[AuditFeedbackEvent], output_path: str | Path) -> int:
    out = Path(output_path)
    out.parent.mkdir(parents=True, exist_ok=True)
    cnt = 0
    with out.open("w", encoding="utf-8") as fh:
        for ev in events:
            fh.write(json.dumps(ev.to_dict(), ensure_ascii=False) + "\n")
            cnt += 1
    return cnt
