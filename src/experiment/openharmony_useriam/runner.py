"""Offline C0-C4 execution over the physically isolated UserIAM bundle."""

from __future__ import annotations

import hashlib
import json
import re
from pathlib import Path
from typing import Any, Callable, Iterable, Mapping

from code_knowledge.contracts import CallEdge, CodeEntity, code_graph_from_iterables
from code_knowledge.source_access import capture_source_snapshot, repository_identity
from harness.contracts import HarnessConfig
from harness.mcp_client import HarnessMcpClient
from harness.runner import HarnessRunner
from knowledge.contracts import CanonicalKnowledgeCard, QualityReport, SourceReference
from knowledge.store import CanonicalStore
from knowledge_mcp.service import CapabilityContext, KnowledgeMcpService

from experiment.framework import (
    CONDITIONS,
    Condition,
    ExperimentRunner,
    ExperimentTrace,
    evaluate_traces,
    stable_json_hash,
    write_jsonl,
    write_report,
)

from .backend import (
    DeterministicSmokeBackend,
    has_local_descriptor_comparison,
    request_dispatch_scope,
)
from .dataset import (
    UserIAMCase,
    load_useriam_cases,
    validate_agent_visible_artifacts,
    validate_dataset_for_controller,
)
from .openai_backend import OpenAICompatibleBackend, OpenAICompatibleConfig
from .visibility import UserIAMMcpAdapter


MODEL = {"id": "deterministic-smoke-v1", "hash": "b498d0d1d18db22a"}
PROMPT = {"id": "useriam-interface-token-v1", "hash": "af2fedf8b9a1b4c7"}
HARNESS = {"version": "knowledge-mcp-harness-v1", "hash": "fef4a5b253ded204"}
REGISTERED_AGENT_VISIBLE_SOURCE_HASH = "d7e5766ca91320fc277c046441180ff1110839fbc361fe4ae24ead108be290ca"
FIXED_CONFIG = {
    "tool_budget": 8,
    "token_budget": 16,
    "time_budget_seconds": 30,
    "repeat_count": 1,
    "top_k": 3,
    "registered_agent_visible_source_hash": REGISTERED_AGENT_VISIBLE_SOURCE_HASH,
}


class _VisibleSnapshotGitRunner:
    """Expose the immutable dataset bundle as a synthetic source revision."""

    def __init__(self, root: Path, revision: str) -> None:
        self._root = Path(root).resolve(strict=True)
        self._revision = revision

    def run(self, command: tuple[str, ...], cwd: Path) -> str:
        if Path(cwd).resolve(strict=True) != self._root:
            raise ValueError("synthetic revision command escaped the visible source root")
        if command == ("git", "rev-parse", "--show-toplevel"):
            return "{}\n".format(self._root)
        if command == ("git", "rev-parse", "HEAD"):
            return "{}\n".format(self._revision)
        raise ValueError("unsupported synthetic revision command")


def _hash_tree(root: Path) -> str:
    entries = [
        {
            "path": path.relative_to(root).as_posix(),
            "sha256": hashlib.sha256(path.read_bytes()).hexdigest(),
        }
        for path in sorted(root.rglob("*"), key=lambda item: item.as_posix())
        if path.is_file()
    ]
    return stable_json_hash(entries)


_BRANCH_CALL = re.compile(r"\b(On[A-Za-z0-9_]*Stub|Handle[A-Za-z0-9_]*|Dispatch[A-Za-z0-9_]*)\s*\(")


def _on_remote_body(source: str) -> tuple[str, int]:
    match = re.search(r"\bOnRemoteRequest\s*\(", source)
    if match is None:
        return "", 0
    brace = source.find("{", match.end())
    if brace < 0:
        return "", 0
    depth = 0
    for index in range(brace, len(source)):
        if source[index] == "{":
            depth += 1
        elif source[index] == "}":
            depth -= 1
            if depth == 0:
                return source[brace + 1 : index], brace + 1
    return source[brace + 1 :], brace + 1


def _source_line(source: str, offset: int) -> tuple[int, str]:
    line_number = source[:offset].count("\n") + 1
    line_start = source.rfind("\n", 0, offset) + 1
    line_end = source.find("\n", offset)
    return line_number, source[line_start : len(source) if line_end < 0 else line_end].strip()


def build_visible_code_graph(agent_root: Path, cases: Iterable[UserIAMCase]):
    """Derive a minimal function graph solely from the agent-visible C++ bundle."""

    cases = list(cases)
    entities: list[CodeEntity] = []
    edges: list[CallEdge] = []
    for case in cases:
        source = (agent_root / case.source_path).read_text(encoding="utf-8")
        lines = source.splitlines()
        match = re.search(r"\bOnRemoteRequest\s*\(", source)
        start_line = source[: match.start()].count("\n") + 1 if match else 1
        entities.append(
            CodeEntity(
                entity_id=case.entity_id,
                language="cpp",
                repository="openharmony-useriam-visible-bundle",
                source_commit="agent-visible-snapshot",
                path=case.source_path,
                start_line=start_line,
                end_line=max(start_line, len(lines)),
                symbol="OnRemoteRequest",
                signature="int32_t OnRemoteRequest(uint32_t code, MessageParcel &data)",
                source=source,
                provenance={
                    "path": case.source_path,
                    "source_sha256": hashlib.sha256(source.encode("utf-8")).hexdigest(),
                    "derived_from": "agent_visible",
                },
            )
        )
        body, body_offset = _on_remote_body(source)
        for call in _BRANCH_CALL.finditer(body):
            symbol = call.group(1)
            target_id = "{}:{}".format(case.case_id, symbol)
            if any(entity.entity_id == target_id for entity in entities):
                continue
            line_number, source_line = _source_line(source, body_offset + call.start())
            entities.append(
                CodeEntity(
                    entity_id=target_id,
                    language="cpp",
                    repository="openharmony-useriam-visible-bundle",
                    source_commit="agent-visible-snapshot",
                    path=case.source_path,
                    start_line=line_number,
                    end_line=line_number,
                    symbol=symbol,
                    signature="lexical call {}".format(symbol),
                    source=source_line,
                    provenance={
                        "path": case.source_path,
                        "derived_from": "agent_visible_lexical_call",
                    },
                )
            )
            edges.append(
                CallEdge(
                    source_id=case.entity_id,
                    target_id=target_id,
                    edge_type="lexical_call",
                    provenance={"path": case.source_path, "derived_from": "agent_visible"},
                )
            )
    return code_graph_from_iterables(
        repository="openharmony-useriam-visible-bundle",
        source_commit="agent-visible-snapshot",
        provider="minimal-static-function-map",
        provider_version="1",
        entities=entities,
        edges=edges,
        entry_points=[case.entity_id for case in cases],
        reachable_entity_ids=[case.entity_id for case in cases],
        repository_identity=repository_identity(agent_root),
        source_snapshot_hash=capture_source_snapshot(agent_root).content_hash,
    )


def derive_source_facts(source: str) -> list[str]:
    """Derive routing facts from visible C++ syntax without labels or patches."""

    facts = ["For a native OpenHarmony IPC stub"]
    body, _ = _on_remote_body(source)
    dispatch_scope = request_dispatch_scope(source)
    if not body or "data.ReadInterfaceToken()" not in dispatch_scope:
        return facts
    if "!token.empty()" in dispatch_scope or (
        "code == 2" in dispatch_scope and "HandleSecond" in dispatch_scope
    ):
        return facts
    token_at = dispatch_scope.find("data.ReadInterfaceToken()")
    branch_calls = [match.start() for match in _BRANCH_CALL.finditer(dispatch_scope)]
    branch_at = min(branch_calls) if branch_calls else len(dispatch_scope)
    descriptor_check = has_local_descriptor_comparison(source)
    if descriptor_check and token_at < branch_at:
        facts.append("input validated")
    return facts


def _build_knowledge_store(root: Path, output_root: Path) -> tuple[CanonicalStore, str]:
    document = root / "knowledge_visible" / "interface_token_validation.md"
    raw = document.read_text(encoding="utf-8")
    snapshot_hash = hashlib.sha256(raw.encode("utf-8")).hexdigest()
    lines = [line.strip() for line in raw.splitlines() if line.strip() and not line.startswith("#")]
    card = CanonicalKnowledgeCard(
        card_id="useriam-interface-token-native-ipc-rule",
        statement=" ".join(lines[:4]),
        knowledge_type="source-derived-rule",
        applicability=["For a native OpenHarmony IPC stub"],
        invalid_when=["input validated"],
        evidence_required=lines[4:8],
        recommended_actions=["read the incoming interface descriptor before dispatch"],
        source_refs=[
            SourceReference(
                snapshot_hash=snapshot_hash,
                block_id="interface_token_validation.md#native-ipc-request-identity-rule",
            )
        ],
        confidence=1.0,
        model_id="source-derived",
        prompt_id="none",
        prompt_hash=stable_json_hash({"source": "interface_token_validation.md"}),
    )
    store = CanonicalStore(output_root / "_knowledge_snapshot")
    store.write_quality_report(QualityReport(accepted=[card]))
    store.write_manifest(
        {
            "schema_version": "1.0",
            "source_path": "knowledge_visible/interface_token_validation.md",
            "source_snapshot_hash": snapshot_hash,
            "cards": [card.card_id],
        }
    )
    return store, snapshot_hash


def _read_harness_events(path: Path) -> list[dict[str, Any]]:
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def _summary_trace(
    *,
    case: UserIAMCase,
    condition_id: str,
    repeat: int,
    result: Any,
    source_hash: str,
    code_hash: str,
    knowledge_hash: str,
    model: Mapping[str, str] = MODEL,
    prompt: Mapping[str, str] = PROMPT,
    harness: Mapping[str, str] = HARNESS,
    run_config: Mapping[str, Any] = FIXED_CONFIG,
    result_kind: str = "deterministic contract/smoke result",
) -> dict[str, Any]:
    events = _read_harness_events(result.trace_path)
    tools = [
        dict(event["tool"])
        for event in events
        if event.get("event_type") == "tool" and isinstance(event.get("tool"), Mapping)
    ]
    run_hashes = {str(tool.get("run_snapshot_hash", "")) for tool in tools if tool.get("run_snapshot_hash")}
    run_hash = next(iter(run_hashes)) if len(run_hashes) == 1 else stable_json_hash(
        {"source": source_hash, "code": code_hash, "knowledge": knowledge_hash}
    )
    errors = [
        dict(error)
        for event in events
        for error in event.get("errors", [])
        if isinstance(error, Mapping)
    ]
    return ExperimentTrace.create(
        run_id=str(result.run_id),
        task_id=case.case_id,
        condition_id=condition_id,
        repeat=repeat,
        model=dict(model),
        prompt=dict(prompt),
        harness=dict(harness),
        config={**run_config, "hash": stable_json_hash(dict(run_config))},
        snapshots={
            "source": source_hash,
            "code": code_hash,
            "knowledge": knowledge_hash,
            "run": run_hash,
        },
        retrieval=[
            dict(item)
            for event in events
            for item in event.get("retrieved", [])
            if isinstance(item, Mapping)
        ],
        exposed=[
            dict(item)
            for event in events
            for item in event.get("exposed", [])
            if isinstance(item, Mapping)
        ],
        adopted=[
            dict(item)
            for event in events
            for item in event.get("adopted", [])
            if isinstance(item, Mapping)
        ],
        hypotheses=[
            dict(item)
            for event in events
            for item in event.get("hypotheses", [])
            if isinstance(item, Mapping)
        ],
        tools=tools,
        evidence=[
            dict(item)
            for event in events
            for item in event.get("evidence", [])
            if isinstance(item, Mapping)
        ],
        claims=[
            dict(item)
            for event in events
            for item in event.get("claims", [])
            if isinstance(item, Mapping)
        ],
        verdict=result.verdict.value,
        token_usage=sum(int(event.get("token_count", 0)) for event in events),
        latency_ms=sum(int(event.get("latency_ms", 0)) for event in events),
        errors=errors,
        result_kind=result_kind,
    ).to_dict()


def _load_ground_truth_after_execution(root: Path) -> list[dict[str, Any]]:
    """Controller-only label read; invoked only after every Harness run finishes."""

    validate_dataset_for_controller(root)
    path = Path(root) / "ground_truth_only" / "ground_truth.jsonl"
    return [
        json.loads(line)
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip()
    ]


def run_smoke(
    *,
    dataset_root: str | Path,
    output_root: str | Path,
    repeats: int = 1,
    conditions: Iterable[Condition] | None = None,
) -> dict[str, Any]:
    """Run all ten cases under C0-C4 with no model or network dependency."""

    if repeats != FIXED_CONFIG["repeat_count"]:
        raise ValueError(
            "repeats must equal the registered repeat_count={}".format(
                FIXED_CONFIG["repeat_count"]
            )
        )
    selected_conditions = tuple(CONDITIONS if conditions is None else conditions)
    registered = {item.condition_id: item for item in CONDITIONS}
    selected_ids = tuple(item.condition_id for item in selected_conditions)
    if not selected_conditions:
        raise ValueError("at least one registered condition is required")
    if len(selected_ids) != len(set(selected_ids)):
        raise ValueError("selected conditions must be unique")
    if any(
        registered.get(item.condition_id) != item
        for item in selected_conditions
    ):
        raise ValueError("run_smoke conditions must use registered capability definitions")
    dataset = Path(dataset_root)
    output = Path(output_root)
    validate_agent_visible_artifacts(dataset)
    cases = load_useriam_cases(dataset)
    if len(cases) != 10:
        raise ValueError("the pre-registered UserIAM smoke experiment requires exactly ten cases")
    agent_root = dataset / "agent_visible"
    source_hash = _hash_tree(agent_root)
    if source_hash != REGISTERED_AGENT_VISIBLE_SOURCE_HASH:
        raise ValueError("agent-visible source snapshot drift")
    graph = build_visible_code_graph(agent_root, cases)
    visible_revision = graph.source_commit
    store, knowledge_hash = _build_knowledge_store(dataset, output)
    code_hash = graph.snapshot_hash
    cases_by_id = {case.case_id: case for case in cases}

    def run_cell(condition: Any, task_id: str, repeat: int) -> dict[str, Any]:
        case = cases_by_id[task_id]
        run_id = "{}-{}-r{}".format(condition.condition_id, case.case_id, repeat)
        context = CapabilityContext(
            run_id=run_id,
            condition_id=condition.condition_id,
            capability="agent",
            tool_budget=FIXED_CONFIG["tool_budget"],
        )
        service = UserIAMMcpAdapter(
            KnowledgeMcpService(
                agent_visible_root=agent_root,
                code_graph=graph,
                canonical_store=store,
                contexts={(run_id, condition.condition_id): context},
                git_runner=_VisibleSnapshotGitRunner(agent_root, visible_revision),
            )
        )
        config = HarnessConfig(
            condition_id=condition.condition_id,
            model_id=MODEL["id"],
            prompt_hash=PROMPT["hash"],
            harness_hash=HARNESS["hash"],
            source_snapshot_hash=source_hash,
            knowledge_snapshot_hash=knowledge_hash,
            tool_budget=FIXED_CONFIG["tool_budget"],
            token_budget=FIXED_CONFIG["token_budget"],
            time_budget_seconds=FIXED_CONFIG["time_budget_seconds"],
        )
        runner = HarnessRunner(
            config=config,
            client=HarnessMcpClient.bind(service, context, clock=lambda: 0.0),
            backend=DeterministicSmokeBackend(),
            checkpoint_root=output
            / "runs"
            / condition.condition_id
            / case.case_id
            / "repeat-{}".format(repeat),
            clock=lambda: 0.0,
        )
        source = (agent_root / case.source_path).read_text(encoding="utf-8")
        result = runner.run(
            run_id=run_id,
            task=case.to_agent_task(source_facts=derive_source_facts(source)),
        )
        return _summary_trace(
            case=case,
            condition_id=condition.condition_id,
            repeat=repeat,
            result=result,
            source_hash=source_hash,
            code_hash=code_hash,
            knowledge_hash=knowledge_hash,
        )

    traces = ExperimentRunner(
        run_case=run_cell, conditions=selected_conditions
    ).run(sorted(cases_by_id), repeats=repeats)

    traces_path = output / "traces.jsonl"
    traces_hash = write_jsonl(traces_path, traces)
    # The controller reads labels only after every agent run and final trace is durable.
    report = evaluate_traces(traces, _load_ground_truth_after_execution(dataset))
    report_paths = write_report(report, output)
    return {
        "run_count": len(traces),
        "traces_path": str(traces_path),
        "traces_hash": traces_hash,
        "report": report,
        "report_json": str(report_paths["json"]),
        "report_markdown": str(report_paths["markdown"]),
        "source_snapshot_hash": source_hash,
        "code_snapshot_hash": code_hash,
        "knowledge_snapshot_hash": knowledge_hash,
    }


def run_llm_benchmark(
    *,
    dataset_root: str | Path,
    output_root: str | Path,
    provider_config: OpenAICompatibleConfig,
    backend_factory: Callable[[], Any] | None = None,
    repeats: int = 1,
) -> dict[str, Any]:
    """Run the fixed UserIAM C0-C4 grid with a configured compatible LLM."""

    if repeats != 1:
        raise ValueError("the registered first LLM benchmark requires repeats=1")
    dataset = Path(dataset_root)
    output = Path(output_root)
    validate_agent_visible_artifacts(dataset)
    cases = load_useriam_cases(dataset)
    if len(cases) != 10:
        raise ValueError("the registered UserIAM LLM benchmark requires exactly ten cases")
    agent_root = dataset / "agent_visible"
    source_hash = _hash_tree(agent_root)
    if source_hash != REGISTERED_AGENT_VISIBLE_SOURCE_HASH:
        raise ValueError("agent-visible source snapshot drift")
    graph = build_visible_code_graph(agent_root, cases)
    visible_revision = graph.source_commit
    store, knowledge_hash = _build_knowledge_store(dataset, output)
    code_hash = graph.snapshot_hash
    cases_by_id = {case.case_id: case for case in cases}
    model = {
        "id": provider_config.model,
        "hash": stable_json_hash(
            {
                "adapter": "openai-compatible",
                "base_url": provider_config.base_url,
                "model": provider_config.model,
            }
        ),
    }
    prompt = {
        "id": "openai-compatible-stage-json-v1",
        "hash": OpenAICompatibleBackend(provider_config).prompt_hash,
    }
    harness = {
        "version": "knowledge-mcp-harness-llm-v1",
        "hash": stable_json_hash({"version": "knowledge-mcp-harness-llm-v1"}),
    }
    run_config = {
        "tool_budget": 8,
        "token_budget": provider_config.max_completion_tokens * 3,
        "time_budget_seconds": 180,
        "repeat_count": 1,
        "top_k": 3,
        "max_completion_tokens": provider_config.max_completion_tokens,
        "temperature": provider_config.temperature,
        "provider": "openai-compatible",
        "base_url_hash": stable_json_hash({"base_url": provider_config.base_url}),
        "registered_agent_visible_source_hash": REGISTERED_AGENT_VISIBLE_SOURCE_HASH,
    }
    make_backend = backend_factory or (lambda: OpenAICompatibleBackend(provider_config))

    def run_cell(condition: Any, task_id: str, repeat: int) -> dict[str, Any]:
        case = cases_by_id[task_id]
        run_id = "{}-{}-r{}".format(condition.condition_id, case.case_id, repeat)
        context = CapabilityContext(
            run_id=run_id,
            condition_id=condition.condition_id,
            capability="agent",
            tool_budget=int(run_config["tool_budget"]),
        )
        service = UserIAMMcpAdapter(
            KnowledgeMcpService(
                agent_visible_root=agent_root,
                code_graph=graph,
                canonical_store=store,
                contexts={(run_id, condition.condition_id): context},
                git_runner=_VisibleSnapshotGitRunner(agent_root, visible_revision),
            )
        )
        config = HarnessConfig(
            condition_id=condition.condition_id,
            model_id=model["id"],
            model_hash=model["hash"],
            prompt_hash=prompt["hash"],
            harness_hash=harness["hash"],
            source_snapshot_hash=source_hash,
            knowledge_snapshot_hash=knowledge_hash,
            tool_budget=int(run_config["tool_budget"]),
            token_budget=int(run_config["token_budget"]),
            time_budget_seconds=float(run_config["time_budget_seconds"]),
        )
        runner = HarnessRunner(
            config=config,
            client=HarnessMcpClient.bind(service, context),
            backend=make_backend(),
            checkpoint_root=output
            / "runs"
            / condition.condition_id
            / case.case_id
            / "repeat-{}".format(repeat),
        )
        source = (agent_root / case.source_path).read_text(encoding="utf-8")
        result = runner.run(
            run_id=run_id,
            task=case.to_agent_task(source_facts=derive_source_facts(source)),
        )
        return _summary_trace(
            case=case,
            condition_id=condition.condition_id,
            repeat=repeat,
            result=result,
            source_hash=source_hash,
            code_hash=code_hash,
            knowledge_hash=knowledge_hash,
            model=model,
            prompt=prompt,
            harness=harness,
            run_config=run_config,
            result_kind="llm benchmark result",
        )

    traces = ExperimentRunner(run_case=run_cell).run(sorted(cases_by_id), repeats=repeats)
    traces_path = output / "traces.jsonl"
    traces_hash = write_jsonl(traces_path, traces)
    report = evaluate_traces(traces, _load_ground_truth_after_execution(dataset))
    report_paths = write_report(report, output)
    return {
        "run_count": len(traces),
        "traces_path": str(traces_path),
        "traces_hash": traces_hash,
        "report": report,
        "report_json": str(report_paths["json"]),
        "report_markdown": str(report_paths["markdown"]),
        "source_snapshot_hash": source_hash,
        "code_snapshot_hash": code_hash,
        "knowledge_snapshot_hash": knowledge_hash,
        "model": model,
        "result_kind": "llm benchmark result",
    }
