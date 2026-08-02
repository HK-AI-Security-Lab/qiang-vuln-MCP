from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path
from typing import Any

import pytest

from code_knowledge.contracts import CallEdge, CodeEntity, code_graph_from_iterables
from code_knowledge.source_access import capture_source_snapshot, repository_identity
from knowledge.contracts import CanonicalKnowledgeCard, QualityReport, SourceReference
from knowledge.store import CanonicalStore
from knowledge_mcp.service import CapabilityContext, KnowledgeMcpService

from harness.contracts import (
    HarnessConfig,
    ProviderExecutionResult,
    ProviderUsage,
    Verdict,
)
from harness.mcp_client import HarnessMcpClient
from harness.runner import HarnessRunner


class LedgerBackend:
    def __init__(self) -> None:
        self.messages: list[tuple[str, dict[str, Any]]] = []

    def generate(self, stage: str, message: dict[str, Any], execution: Any) -> Any:
        self.messages.append((stage, message))
        refs = [item["ref"] for item in message["stage_evidence_refs"]]
        assert refs
        if stage == "triage":
            output = {"candidate_ids": [refs[0]]}
        elif stage == "analyze":
            output = {
                "hypothesis": "untrusted input reaches sink",
                "citations": [refs[0]],
                "applicability": ["untrusted input"],
                "evidence_gaps": [],
                "adopted_refs": [refs[0]],
            }
        else:
            output = {
                "decision": "vulnerable",
                "evidence": [{"ref": refs[0], "claim": "sink receives untrusted input"}],
                "claims": [{"text": "source evidence reaches the sink"}],
            }
        return ProviderExecutionResult(
            agent_output=output,
            usage=ProviderUsage(
                requested_max_tokens=execution.max_tokens,
                completion_tokens=1,
                provider_response_hash="workflow-response",
            ),
        )


class FakeReadOnlyGitRunner:
    def __init__(self, *, root: Path, commit: str) -> None:
        self.root = root.resolve()
        self.commit = commit

    def run(self, command: tuple[str, ...], cwd: Path) -> str:
        assert Path(cwd).resolve() == self.root
        if command == ("git", "rev-parse", "--show-toplevel"):
            return "{}\n".format(self.root)
        if command == ("git", "rev-parse", "HEAD"):
            return "{}\n".format(self.commit)
        raise AssertionError("unexpected Git command: {}".format(command))


def _build_service(tmp_path: Path) -> tuple[KnowledgeMcpService, dict[str, CapabilityContext]]:
    source_root = tmp_path / "agent-visible"
    source_root.mkdir()
    (source_root / "entry.cpp").write_text(
        "void entry() {\n  sink(input);\n}\n",
        encoding="utf-8",
    )
    entity = CodeEntity(
        entity_id="entry",
        language="cpp",
        repository="fixture",
        source_commit="commit-1",
        path="entry.cpp",
        start_line=1,
        end_line=3,
        symbol="entry",
        signature="void entry()",
        source="void entry() { sink(input); }",
        provenance={"source_commit": "commit-1"},
    )
    sink = CodeEntity(
        entity_id="sink",
        language="cpp",
        repository="fixture",
        source_commit="commit-1",
        path="entry.cpp",
        start_line=1,
        end_line=3,
        symbol="sink",
        signature="void sink()",
        source="void sink();",
        provenance={"source_commit": "commit-1"},
    )
    graph = code_graph_from_iterables(
        repository="fixture",
        source_commit="commit-1",
        provider="test",
        provider_version="1",
        entities=[entity, sink],
        edges=[CallEdge("entry", "sink", "direct", {"source_commit": "commit-1"})],
        entry_points=["entry"],
        reachable_entity_ids=["entry", "sink"],
        repository_identity=repository_identity(source_root),
        source_snapshot_hash=capture_source_snapshot(source_root).content_hash,
    )
    store = CanonicalStore(tmp_path / "knowledge")
    store.write_quality_report(
        QualityReport(
            accepted=[
                CanonicalKnowledgeCard(
                    card_id="validation-card",
                    statement="Validate untrusted input before sink.",
                    knowledge_type="rule",
                    applicability=["untrusted input"],
                    invalid_when=[],
                    evidence_required=["source evidence"],
                    recommended_actions=["trace sink"],
                    source_refs=[SourceReference("wiki-snapshot", "block-1")],
                    confidence=1.0,
                    model_id="offline",
                    prompt_id="prompt",
                    prompt_hash="hash",
                )
            ]
        )
    )
    contexts = {
        condition: CapabilityContext("run-{}".format(condition), condition, "agent", tool_budget=20)
        for condition in ("C0", "C1", "C2", "C3", "C4")
    }
    service = KnowledgeMcpService(
        agent_visible_root=source_root,
        code_graph=graph,
        canonical_store=store,
        contexts={(context.run_id, context.condition_id): context for context in contexts.values()},
        git_runner=FakeReadOnlyGitRunner(root=source_root, commit="commit-1"),
    )
    return service, contexts


def _config(condition_id: str) -> HarnessConfig:
    return HarnessConfig(
        condition_id=condition_id,
        model_id="scripted",
        prompt_hash="prompt",
        harness_hash="harness",
        source_snapshot_hash="source",
        knowledge_snapshot_hash="knowledge",
        tool_budget=10,
        token_budget=100,
        time_budget_seconds=30,
    )


@pytest.mark.parametrize(
    ("condition_id", "expected_phase_tools"),
    [
        (
            "C0",
            {
                "TRIAGE": {"read_source_file"},
                "ANALYZE": {"read_source_file"},
                "VERIFY": {"read_source_file"},
            },
        ),
        (
            "C1",
            {
                "TRIAGE": {"read_source_file", "read_function", "get_call_graph"},
                "ANALYZE": {"get_call_graph"},
                "VERIFY": {"get_call_graph"},
            },
        ),
        (
            "C2",
            {
                "TRIAGE": {"read_source_file", "search_knowledge"},
                "ANALYZE": {"read_source_file", "search_knowledge"},
                "VERIFY": {"read_source_file", "search_knowledge"},
            },
        ),
        (
            "C3",
            {
                "TRIAGE": {"read_source_file", "retrieve_for_state"},
                "ANALYZE": {"read_source_file", "retrieve_for_state"},
                "VERIFY": {"read_source_file", "retrieve_for_state"},
            },
        ),
        (
            "C4",
            {
                "TRIAGE": {"read_source_file", "retrieve_for_state"},
                "ANALYZE": {"read_source_file", "retrieve_for_state"},
                "VERIFY": {"read_source_file", "retrieve_for_state"},
            },
        ),
    ],
)
def test_service_backed_workflows_enforce_documented_c0_to_c4_tools(
    tmp_path: Path,
    condition_id: str,
    expected_phase_tools: dict[str, set[str]],
) -> None:
    service, contexts = _build_service(tmp_path)
    backend = LedgerBackend()
    runner = HarnessRunner(
        config=_config(condition_id),
        client=HarnessMcpClient.bind(service, contexts[condition_id]),
        backend=backend,
        checkpoint_root=tmp_path / "runs",
    )
    task = {
        "task_id": "case-1",
        "focus": "untrusted input",
        "facts": ["untrusted input"],
        "source_path": "entry.cpp",
        "entity_id": "entry",
    }

    result = runner.run(run_id="run-{}".format(condition_id), task=task)

    assert result.verdict is Verdict.VULNERABLE
    events = [
        json.loads(line)
        for line in result.trace_path.read_text(encoding="utf-8").splitlines()
        if line
    ]
    phase_tools = {
        phase: {
            event["tool"]["name"]
            for event in events
            if event["event_type"] == "tool" and event["phase"] == phase
        }
        for phase in expected_phase_tools
    }
    assert phase_tools == expected_phase_tools
    tool_events = [event for event in events if event["event_type"] == "tool"]
    assert {
        event["tool"]["run_snapshot_hash"]
        for event in tool_events
    } == {tool_events[0]["tool"]["run_snapshot_hash"]}
    if condition_id in {"C3", "C4"}:
        modes = {
            event["tool"]["arguments"]["routing_mode"]
            for event in events
            if event["event_type"] == "tool" and event["tool"]["name"] == "retrieve_for_state"
        }
        assert modes == ({"ungated"} if condition_id == "C3" else {"gated"})
    assert [stage for stage, _ in backend.messages] == ["triage", "analyze", "verify"]


@pytest.mark.parametrize("condition_id", ["C2", "C3", "C4"])
def test_service_separates_tool_provenance_from_stable_run_snapshot(
    tmp_path: Path, condition_id: str
) -> None:
    service, contexts = _build_service(tmp_path)
    context = contexts[condition_id]
    source = service.call_tool("read_source_file", {"path": "entry.cpp"}, context)
    if condition_id == "C2":
        second = service.call_tool("search_knowledge", {"query": "untrusted input"}, context)
    else:
        second = service.call_tool(
            "retrieve_for_state",
            {
                "routing_mode": "ungated" if condition_id == "C3" else "gated",
                "state": {"focus": "untrusted input", "facts": ["untrusted input"]},
            },
            context,
        )

    assert "result" in source and "result" in second
    assert source["snapshot_hash"] != second["snapshot_hash"]
    assert source["run_snapshot_hash"]
    assert source["run_snapshot_hash"] == second["run_snapshot_hash"]


@pytest.mark.parametrize("component", ["source", "code_graph", "accepted_knowledge"])
def test_service_rejects_true_combined_run_snapshot_drift(
    tmp_path: Path, component: str
) -> None:
    service, contexts = _build_service(tmp_path)
    context = contexts["C3"]
    first = service.call_tool("read_source_file", {"path": "entry.cpp"}, context)
    if component == "source":
        (service.agent_visible_root / "entry.cpp").write_text(
            "void entry() { sink(other); }\n", encoding="utf-8"
        )
    elif component == "code_graph":
        assert service.code_graph is not None
        service.code_graph = replace(service.code_graph, snapshot_hash="different-code-graph")
    else:
        assert service.canonical_store is not None
        accepted = service.canonical_store.cards_dir / "accepted.jsonl"
        accepted.write_text(accepted.read_text(encoding="utf-8") + "\n", encoding="utf-8")
    changed = service.call_tool("read_source_file", {"path": "entry.cpp"}, context)

    assert first["run_snapshot_hash"]
    assert changed["error"]["code"] == "snapshot_mismatch"


@pytest.mark.parametrize("condition_id", ["C3", "C4"])
def test_service_rejects_direct_knowledge_or_graph_bypass_for_retrieval_conditions(
    tmp_path: Path, condition_id: str
) -> None:
    service, contexts = _build_service(tmp_path)
    client = HarnessMcpClient.bind(service, contexts[condition_id])

    responses = [
        client.call("read_function", {"entity_id": "entry"}),
        client.call("search_knowledge", {"query": "untrusted input"}),
        client.call("get_knowledge_card", {"card_id": "validation-card"}),
        client.call("get_call_graph", {"entity_id": "entry"}),
        client.call("query_rules", {"keyword": "input"}),
        client.call("query_cases", {"keyword": "input"}),
        client.call("query_rag", {"text": "input"}),
        client.call("broker_match", {"observation": "input"}),
        client.call("ingest_wiki", {"seed_url": "https://example.test"}),
        client.call("index_repository", {"repository": "fixture"}),
        client.call("get_ingestion_status", {}),
        client.call("get_manifest", {}),
        client.call(
            "retrieve_for_state",
            {
                "routing_mode": "gated" if condition_id == "C3" else "ungated",
                "state": {"focus": "untrusted input", "facts": ["untrusted input"]},
            },
        ),
    ]

    assert [response["error"]["code"] for response in responses] == ["policy_denied"] * len(responses)
    assert {record.error["code"] for record in client.drain_records() if record.error} == {"policy_denied"}


def test_harness_trace_retains_service_policy_error_from_attempted_c4_bypass(
    tmp_path: Path,
) -> None:
    service, contexts = _build_service(tmp_path)
    client = HarnessMcpClient.bind(service, contexts["C4"])

    class BypassBackend(LedgerBackend):
        def generate(self, stage: str, message: dict[str, Any], execution: Any) -> dict[str, Any]:
            if stage == "triage":
                client.call("get_call_graph", {"entity_id": "entry"})
            return super().generate(stage, message, execution)

    runner = HarnessRunner(
        config=_config("C4"),
        client=client,
        backend=BypassBackend(),
        checkpoint_root=tmp_path / "runs",
    )
    result = runner.run(
        run_id="run-C4",
        task={
            "task_id": "case-1",
            "focus": "untrusted input",
            "facts": ["untrusted input"],
            "source_path": "entry.cpp",
            "entity_id": "entry",
        },
    )

    assert result.verdict is Verdict.INCONCLUSIVE
    trace_text = result.trace_path.read_text(encoding="utf-8")
    assert "policy_denied" in trace_text
