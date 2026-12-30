"""Domain Reasoning Graph (rgraph) package for business-invariant code auditing."""

__version__ = "0.2.0"

from .distill import distill_ab_results, distill_audit_events, mine_unresolved_questions
from .drift import build_anchor_locks, check_anchor_drift, parse_evidence_anchors
from .events import (
    AuditFeedbackEvent,
    load_audit_events,
    parse_sarif_events,
    parse_standard_events,
    parse_thehive_events,
    write_events_jsonl,
)
from .miner import mine_l2_invariants, resolve_llm_credentials, sync_kanban_snapshot
from .retrieval import extract_code_symbols, extract_node_index_symbols, score_and_pack_nodes
from .review import apply_review_decisions
from .scaffold import derive_repo_slug, init_repository_scaffold
from .scanner import (
    DEFAULT_SCANNER_REGISTRY,
    PluginScanReport,
    ScannerPlugin,
    ScannerRegistry,
    YamlRegexScannerPlugin,
)
from .skill_bridge import resolve_skill_root
from .sqlite_store import SQLiteGraphStore, compute_candidate_fingerprint
from .store import DomainRouter, GraphStore, YAMLGraphStore, load_layered_graph, open_graph_store
from .tasks import export_hunt_tasks, write_hunt_tasks_jsonl
from .workbench import render_workbench_html, serve_workbench

__all__ = [
    "__version__",
    "DomainRouter",
    "GraphStore",
    "YAMLGraphStore",
    "SQLiteGraphStore",
    "DEFAULT_SCANNER_REGISTRY",
    "PluginScanReport",
    "ScannerPlugin",
    "ScannerRegistry",
    "YamlRegexScannerPlugin",
    "AuditFeedbackEvent",
    "load_audit_events",
    "parse_sarif_events",
    "parse_thehive_events",
    "parse_standard_events",
    "write_events_jsonl",
    "extract_code_symbols",
    "extract_node_index_symbols",
    "score_and_pack_nodes",
    "resolve_skill_root",
    "init_repository_scaffold",
    "mine_l2_invariants",
    "resolve_llm_credentials",
    "sync_kanban_snapshot",
    "derive_repo_slug",
    "compute_candidate_fingerprint",
    "build_anchor_locks",
    "check_anchor_drift",
    "parse_evidence_anchors",
    "load_layered_graph",
    "open_graph_store",
    "export_hunt_tasks",
    "write_hunt_tasks_jsonl",
    "distill_ab_results",
    "distill_audit_events",
    "mine_unresolved_questions",
    "apply_review_decisions",
    "render_workbench_html",
    "serve_workbench",
]
