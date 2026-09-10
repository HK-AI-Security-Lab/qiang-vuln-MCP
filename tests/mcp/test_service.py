from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from code_knowledge.legacy import (
    OpenAntAdapter,
    ProviderError,
    validate_and_index_readonly_checkout,
)
from knowledge.contracts import CanonicalKnowledgeCard, QualityReport, SourceReference
from knowledge.store import CanonicalStore
from knowledge_mcp.service import CapabilityContext, KnowledgeMcpService
from harness.mcp_client import HarnessMcpClient


class FakeOpenAntRunner:
    def run(self, _: Path) -> dict:
        return {
            "source_commit": "source-commit",
            "provider_version": "test-provider",
            "functions": [
                {
                    "id": "handler",
                    "name": "handler",
                    "signature": "void handler()",
                    "file_path": "handler.cpp",
                    "start_line": 1,
                    "end_line": 3,
                    "is_entry_point": True,
                },
                {
                    "id": "validate",
                    "name": "validate",
                    "signature": "bool validate()",
                    "file_path": "handler.cpp",
                    "start_line": 4,
                    "end_line": 6,
                },
            ],
            "callGraph": {"handler": ["validate"]},
        }


class FakeReadOnlyGitRunner:
    def __init__(self, *, root: Path, commit: str) -> None:
        self.root = root.resolve()
        self.commit = commit

    def run(self, command: tuple[str, ...], cwd: Path) -> str:
        assert Path(cwd).resolve() == self.root
        if command == ("git", "rev-parse", "HEAD"):
            return self.commit + "\n"
        if command == ("git", "rev-parse", "--show-toplevel"):
            return str(self.root) + "\n"
        raise AssertionError("unexpected Git command: {}".format(command))


class FakeIndexGitRunner(FakeReadOnlyGitRunner):
    def run(self, command: tuple[str, ...], cwd: Path) -> str:
        if command == ("git", "status", "--porcelain"):
            assert Path(cwd).resolve() == self.root
            return ""
        return super().run(command, cwd)


class FakeLegacyStore:
    def query_rules(self, keyword: str | None, top_k: int) -> list[dict]:
        return [{"kind": "rule", "keyword": keyword, "top_k": top_k}]

    def query_cases(self, keyword: str | None, top_k: int) -> list[dict]:
        return [{"kind": "case", "keyword": keyword, "top_k": top_k}]

    def query_rag(self, text: str, top_k: int) -> list[dict]:
        return [{"kind": "rag", "text": text, "top_k": top_k}]


def _card(
    card_id: str,
    *,
    statement: str,
    applicability: list[str] | None = None,
    invalid_when: list[str] | None = None,
) -> CanonicalKnowledgeCard:
    return CanonicalKnowledgeCard(
        card_id=card_id,
        statement=statement,
        knowledge_type="rule",
        applicability=applicability or [],
        invalid_when=invalid_when or [],
        evidence_required=["show validation path"],
        recommended_actions=["trace handler"],
        source_refs=[SourceReference(snapshot_hash="wiki-snapshot", block_id="block-1")],
        confidence=0.9,
        model_id="offline",
        prompt_id="prompt",
        prompt_hash="prompt-hash",
    )


def _service(tmp_path: Path) -> tuple[KnowledgeMcpService, dict[str, CapabilityContext]]:
    source_root = tmp_path / "agent-visible"
    source_root.mkdir()
    (source_root / "handler.cpp").write_text(
        "void handler() {\n  validate();\n}\nbool validate() {\n  return true;\n}\n",
        encoding="utf-8",
    )
    graph = OpenAntAdapter(FakeOpenAntRunner()).index_repository(source_root)

    canonical_store = CanonicalStore(tmp_path / "knowledge")
    canonical_store.write_quality_report(
        QualityReport(
            accepted=[
                _card(
                    "risk-card",
                    statement="Validate untrusted request before dispatch.",
                    applicability=["untrusted request"],
                    invalid_when=["input validated"],
                ),
                _card(
                    "safe-card",
                    statement="Trace handler call paths for authentication evidence.",
                ),
            ]
        )
    )
    contexts = {
        "C0": CapabilityContext("run-c0", "C0", "agent", tool_budget=20),
        "C1": CapabilityContext("run-c1", "C1", "agent", tool_budget=20),
        "C1-next": CapabilityContext("run-c1-next", "C1", "agent", tool_budget=20),
        "C2": CapabilityContext("run-c2", "C2", "agent", tool_budget=20),
        "C3": CapabilityContext("run-c3", "C3", "agent", tool_budget=20),
        "C3-next": CapabilityContext("run-c3-next", "C3", "agent", tool_budget=20),
        "C4": CapabilityContext("run-c4", "C4", "agent", tool_budget=20),
        "budget": CapabilityContext("budget-run", "C0", "agent", tool_budget=0),
        "controller": CapabilityContext("controller-run", "controller", "controller"),
        "compat": CapabilityContext("compat-run", "compat", "compatibility"),
    }
    service = KnowledgeMcpService(
        agent_visible_root=source_root,
        code_graph=graph,
        canonical_store=canonical_store,
        contexts={(value.run_id, value.condition_id): value for value in contexts.values()},
        git_runner=FakeReadOnlyGitRunner(root=source_root, commit="source-commit"),
        legacy_store=FakeLegacyStore(),
        broker_matcher=lambda request: {"matched": request["observation"]},
        ingest_wiki=lambda arguments: {"job_id": "ingest-1", "request": arguments},
    )
    return service, contexts


def _assert_envelope(response: dict) -> None:
    assert response["request_id"]
    assert response["schema_version"] == "1.0"
    assert response["snapshot_hash"]
    assert ("result" in response) != ("error" in response)


@pytest.mark.parametrize("tool_name", [None, 7, ["read_source_file"], {"tool": "read_source_file"}])
def test_mcp_untrusted_non_string_or_unhashable_tool_names_return_an_error_envelope(
    tmp_path: Path, tool_name: object
) -> None:
    service, contexts = _service(tmp_path)

    response = service.call_tool(tool_name, {}, contexts["C0"])

    _assert_envelope(response)
    assert response["error"]["code"] == "invalid_input"


def test_mcp_enforces_c0_to_c4_capability_whitelists_and_response_envelopes(
    tmp_path: Path,
) -> None:
    service, contexts = _service(tmp_path)

    c0_source = service.call_tool(
        "read_source_file", {"path": "handler.cpp"}, contexts["C0"]
    )
    _assert_envelope(c0_source)
    assert "validate" in c0_source["result"]["content"]
    assert c0_source["result"]["provenance"]["path"] == "handler.cpp"
    c0_graph = service.call_tool(
        "get_call_graph", {"entity_id": "handler"}, contexts["C0"]
    )
    assert c0_graph["error"]["code"] == "policy_denied"

    c1_function = service.call_tool(
        "read_function", {"entity_id": "validate"}, contexts["C1"]
    )
    assert c1_function["result"]["entity"]["entity_id"] == "validate"
    c1_graph = service.call_tool(
        "get_call_graph",
        {"entity_id": "handler", "direction": "forward", "depth": 1, "node_limit": 2},
        contexts["C1"],
    )
    assert [node["entity_id"] for node in c1_graph["result"]["nodes"]] == [
        "handler",
        "validate",
    ]

    c2_search = service.call_tool(
        "search_knowledge", {"query": "validate request", "top_k": 2}, contexts["C2"]
    )
    assert [card["card_id"] for card in c2_search["result"]["cards"]] == ["risk-card"]
    assert c2_search["result"]["cards"][0]["matching_reason"]
    c2_quarantine = service.call_tool(
        "search_knowledge",
        {"query": "validate", "quality_status": "quarantine"},
        contexts["C2"],
    )
    assert c2_quarantine["error"]["code"] == "policy_denied"

    state = {
        "facts": ["input validated", "trusted request"],
        "focus": "request validation",
    }
    c3 = service.call_tool(
        "retrieve_for_state",
        {"state": state, "routing_mode": "ungated", "top_k": 3},
        contexts["C3"],
    )
    assert "risk-card" in [card["card_id"] for card in c3["result"]["cards"]]
    assert c3["result"]["functions"][0]["provenance"]["source_commit"] == "source-commit"
    assert service.call_tool(
        "retrieve_for_state",
        {"state": state, "routing_mode": "gated"},
        contexts["C3"],
    )["error"]["code"] == "policy_denied"

    c4 = service.call_tool(
        "retrieve_for_state",
        {"state": state, "routing_mode": "gated", "top_k": 3},
        contexts["C4"],
    )
    assert [card["card_id"] for card in c4["result"]["cards"]] == ["safe-card"]
    assert [
        (decision["rank"], decision["card_id"], decision["included"])
        for decision in c4["result"]["gated_decisions"]
    ] == [
        (1, "risk-card", False),
        (2, "safe-card", True),
    ]
    assert service.call_tool(
        "search_knowledge", {"query": "validate"}, contexts["C4"]
    )["error"]["code"] == "policy_denied"
    assert service.call_tool(
        "get_call_graph", {"entity_id": "handler"}, contexts["C4"]
    )["error"]["code"] == "policy_denied"


def test_mcp_rejects_management_for_agents_and_allows_controller_and_compatibility_tools(
    tmp_path: Path,
) -> None:
    service, contexts = _service(tmp_path)

    denied = service.call_tool("ingest_wiki", {"seed_url": "https://example.test"}, contexts["C1"])
    assert denied["error"]["code"] == "policy_denied"

    ingested = service.call_tool(
        "ingest_wiki", {"seed_url": "https://example.test"}, contexts["controller"]
    )
    _assert_envelope(ingested)
    assert ingested["result"]["job_id"] == "ingest-1"
    manifest = service.call_tool("get_manifest", {}, contexts["controller"])
    assert manifest["result"]["code_graph"]["source_commit"] == "source-commit"

    rules = service.call_tool(
        "query_rules", {"keyword": "auth", "top_k": 1}, contexts["compat"]
    )
    assert rules["result"] == [{"kind": "rule", "keyword": "auth", "top_k": 1}]
    broker = service.call_tool(
        "broker_match", {"observation": "missing validation"}, contexts["controller"]
    )
    assert broker["result"]["matched"] == "missing validation"
    assert service.call_tool(
        "query_rules", {"keyword": "auth"}, contexts["C2"]
    )["error"]["code"] == "policy_denied"


def test_mcp_rejects_unregistered_and_forged_capability_contexts(tmp_path: Path) -> None:
    service, contexts = _service(tmp_path)

    unregistered = CapabilityContext("unknown-run", "C0", "agent", tool_budget=20)
    assert service.call_tool(
        "read_source_file", {"path": "handler.cpp"}, unregistered
    )["error"]["code"] == "policy_denied"

    forged_controller = CapabilityContext(
        contexts["C0"].run_id,
        contexts["C0"].condition_id,
        "controller",
        tool_budget=None,
    )
    assert service.call_tool(
        "ingest_wiki", {"seed_url": "https://example.test"}, forged_controller
    )["error"]["code"] == "policy_denied"
    assert service.call_tool(
        "read_source_file", {"path": "handler.cpp"}, forged_controller
    )["error"]["code"] == "policy_denied"


def test_mcp_rejects_structurally_equal_forged_context_but_accepts_server_bound_context(
    tmp_path: Path,
) -> None:
    service, contexts = _service(tmp_path)
    registered = contexts["C0"]
    forged_equal = CapabilityContext(
        registered.run_id,
        registered.condition_id,
        registered.capability,
        registered.tool_budget,
        registered.schema_version,
    )

    assert forged_equal == registered
    assert service.call_tool(
        "read_source_file", {"path": "handler.cpp"}, forged_equal
    )["error"]["code"] == "policy_denied"
    assert "result" in service.call_tool(
        "read_source_file", {"path": "handler.cpp"}, registered
    )
    client = HarnessMcpClient.bind(service, registered)
    assert "result" in client.call("read_source_file", {"path": "handler.cpp"})


def test_mcp_provider_failure_retains_safe_provider_reason(tmp_path: Path) -> None:
    service, contexts = _service(tmp_path)

    def fail_index(_: dict) -> dict:
        raise ProviderError("metadata: source_commit is absent")

    service._handlers["index_repository"] = fail_index
    response = service.call_tool(
        "index_repository", {"repository": "fixture"}, contexts["controller"]
    )

    assert response["error"]["code"] == "provider_failure"
    assert response["error"]["message"] == "metadata: source_commit is absent"


def test_source_drift_returns_current_snapshot_mismatch_for_existing_and_new_runs(
    tmp_path: Path,
) -> None:
    source_root = tmp_path / "agent-visible"
    source_root.mkdir()
    source_path = source_root / "source.cpp"
    source_path.write_text("int value = 1;\n", encoding="utf-8")
    context = CapabilityContext("source-run", "C0", "agent")
    next_context = CapabilityContext("source-run-next", "C0", "agent")
    service = KnowledgeMcpService(
        agent_visible_root=source_root,
        contexts={
            ("source-run", "C0"): context,
            ("source-run-next", "C0"): next_context,
        },
    )

    first = service.call_tool("read_source_file", {"path": "source.cpp"}, context)
    repeated = service.call_tool("read_source_file", {"path": "source.cpp"}, context)
    source_path.write_text("int value = 2;\n", encoding="utf-8")
    changed_existing_run = service.call_tool("read_source_file", {"path": "source.cpp"}, context)
    changed_new_run = service.call_tool(
        "read_source_file", {"path": "source.cpp"}, next_context
    )

    assert first["snapshot_hash"] == repeated["snapshot_hash"]
    assert changed_existing_run["error"]["code"] == "snapshot_mismatch"
    assert changed_new_run["error"]["code"] == "snapshot_mismatch"
    from code_knowledge.source_access import capture_source_snapshot

    current_snapshot = capture_source_snapshot(source_root).content_hash
    assert changed_existing_run["snapshot_hash"] == current_snapshot
    assert changed_new_run["snapshot_hash"] == current_snapshot


def test_mcp_rejects_graph_from_a_different_repository_identity(tmp_path: Path) -> None:
    indexed_root = tmp_path / "indexed-repository"
    indexed_root.mkdir()
    source = "void handler() {\n  validate();\n}\nbool validate() {\n  return true;\n}\n"
    (indexed_root / "handler.cpp").write_text(source, encoding="utf-8")
    graph = OpenAntAdapter(FakeOpenAntRunner()).index_repository(indexed_root)

    replacement_root = tmp_path / "replacement-repository"
    replacement_root.mkdir()
    (replacement_root / "handler.cpp").write_text(source, encoding="utf-8")
    context = CapabilityContext("provenance-run", "C1", "agent")

    with pytest.raises(ValueError, match="repository identity"):
        KnowledgeMcpService(
            agent_visible_root=replacement_root,
            code_graph=graph,
            contexts={(context.run_id, context.condition_id): context},
            git_runner=FakeReadOnlyGitRunner(
                root=replacement_root,
                commit="source-commit",
            ),
        )


def test_mcp_accepts_original_root_after_parser_writes_only_to_its_copy(tmp_path: Path) -> None:
    source_root = tmp_path / "indexed-repository"
    source_root.mkdir()
    source = "void handler() {\n  validate();\n}\nbool validate() {\n  return true;\n}\n"
    (source_root / "handler.cpp").write_text(source, encoding="utf-8")

    class CopyWritingRunner(FakeOpenAntRunner):
        def run(self, repository_root: Path, output_root: Path) -> dict:
            (output_root / "parser-output.tmp").write_text("generated", encoding="utf-8")
            return super().run(repository_root)

    graph = validate_and_index_readonly_checkout(
        repo_path=source_root,
        expected_commit="source-commit",
        output_root=tmp_path / "artifacts",
        parser_runner=CopyWritingRunner(),
        command_runner=FakeIndexGitRunner(root=source_root, commit="source-commit"),
    ).graph
    context = CapabilityContext("matching-provenance", "C1", "agent")
    service = KnowledgeMcpService(
        agent_visible_root=source_root,
        code_graph=graph,
        contexts={(context.run_id, context.condition_id): context},
        git_runner=FakeReadOnlyGitRunner(root=source_root, commit="source-commit"),
    )

    response = service.call_tool("read_function", {"entity_id": "handler"}, context)
    assert response["result"]["entity"]["entity_id"] == "handler"
    assert not (source_root / "parser-output.tmp").exists()


def test_run_pins_code_graph_snapshot_and_new_run_can_query_reindexed_graph(
    tmp_path: Path,
) -> None:
    service, contexts = _service(tmp_path)
    first = service.call_tool("get_call_graph", {"entity_id": "handler"}, contexts["C1"])
    service.code_graph = replace(service.code_graph, source_commit="reindexed-commit", snapshot_hash="")

    changed_existing_run = service.call_tool(
        "get_call_graph", {"entity_id": "handler"}, contexts["C1"]
    )
    changed_new_run = service.call_tool(
        "get_call_graph", {"entity_id": "handler"}, contexts["C1-next"]
    )

    assert first["result"]["snapshot_hash"] != changed_new_run["result"]["snapshot_hash"]
    assert changed_existing_run["error"]["code"] == "snapshot_mismatch"


def test_changed_visible_tree_rejects_old_graph_for_existing_and_new_runs(tmp_path: Path) -> None:
    service, contexts = _service(tmp_path)
    first = service.call_tool("get_call_graph", {"entity_id": "handler"}, contexts["C1"])
    source_path = service.agent_visible_root / "handler.cpp"
    source_path.write_text(
        source_path.read_text(encoding="utf-8") + "// source tree changed\n",
        encoding="utf-8",
    )

    changed_existing_run = service.call_tool(
        "get_call_graph", {"entity_id": "handler"}, contexts["C1"]
    )
    changed_new_run = service.call_tool(
        "get_call_graph", {"entity_id": "handler"}, contexts["C1-next"]
    )

    assert changed_existing_run["error"]["code"] == "snapshot_mismatch"
    assert changed_new_run["error"]["code"] == "snapshot_mismatch"


def test_retrieve_snapshot_with_code_graph_includes_agent_visible_tree(tmp_path: Path) -> None:
    service, contexts = _service(tmp_path)
    arguments = {
        "routing_mode": "ungated",
        "state": {"facts": ["untrusted request"], "focus": "validate request"},
    }
    first = service.call_tool("retrieve_for_state", arguments, contexts["C3"])
    source_path = service.agent_visible_root / "handler.cpp"
    source_path.write_text(
        source_path.read_text(encoding="utf-8") + "// source tree changed\n",
        encoding="utf-8",
    )

    changed_existing_run = service.call_tool(
        "retrieve_for_state", arguments, contexts["C3"]
    )
    changed_new_run = service.call_tool(
        "retrieve_for_state", arguments, contexts["C3-next"]
    )

    assert changed_existing_run["error"]["code"] == "snapshot_mismatch"
    assert first["snapshot_hash"] != changed_new_run["snapshot_hash"]


def test_run_pins_accepted_knowledge_for_c2_c3_c4_and_new_run_can_read_updated_kb(
    tmp_path: Path,
) -> None:
    cases = [
        ("C2", "search_knowledge", {"query": "validate"}, "agent"),
        ("C2", "get_knowledge_card", {"card_id": "risk-card"}, "agent"),
        (
            "C3",
            "retrieve_for_state",
            {
                "routing_mode": "ungated",
                "state": {"facts": ["untrusted request"], "focus": "validate request"},
            },
            "agent",
        ),
        (
            "C4",
            "retrieve_for_state",
            {
                "routing_mode": "gated",
                "state": {"facts": ["untrusted request"], "focus": "validate request"},
            },
            "agent",
        ),
    ]
    for index, (condition_id, tool_name, arguments, capability) in enumerate(cases):
        case_root = tmp_path / "case-{}".format(index)
        case_root.mkdir()
        base_service, _ = _service(case_root)
        context = CapabilityContext("run-{}".format(index), condition_id, capability)
        next_context = CapabilityContext("next-{}".format(index), condition_id, capability)
        service = KnowledgeMcpService(
            agent_visible_root=base_service.agent_visible_root,
            code_graph=base_service.code_graph,
            canonical_store=base_service.canonical_store,
            contexts={
                (context.run_id, context.condition_id): context,
                (next_context.run_id, next_context.condition_id): next_context,
            },
            git_runner=FakeReadOnlyGitRunner(
                root=base_service.agent_visible_root,
                commit="source-commit",
            ),
        )

        assert "result" in service.call_tool(tool_name, arguments, context)
        base_service.canonical_store.write_quality_report(
            QualityReport(
                accepted=[
                    _card(
                        "new-card-{}".format(index),
                        statement="Validate updated knowledge snapshot.",
                    )
                ]
            )
        )
        base_service.canonical_store.write_manifest({"revision": index})

        changed_existing_run = service.call_tool(tool_name, arguments, context)
        changed_new_run = service.call_tool(tool_name, arguments, next_context)
        assert changed_existing_run["error"]["code"] == "snapshot_mismatch"
        assert "result" in changed_new_run


def test_gated_retrieval_uses_normalized_fact_policy_and_explains_decisions(
    tmp_path: Path,
) -> None:
    base_service, contexts = _service(tmp_path)
    store = CanonicalStore(tmp_path / "gated-knowledge")
    store.write_quality_report(
        QualityReport(
            accepted=[
                _card(
                    "canary-only",
                    statement="deployment routing evidence",
                    applicability=["rollout=canary"],
                ),
                _card(
                    "retired-release",
                    statement="deployment routing evidence",
                    invalid_when=["release=retired"],
                ),
                _card(
                    "halted-operation",
                    statement="deployment routing evidence",
                    invalid_when=["operation=halted"],
                ),
                _card(
                    "stable-release",
                    statement="deployment routing evidence",
                    applicability=["rollout=stable"],
                ),
            ]
        )
    )
    service = KnowledgeMcpService(
        agent_visible_root=base_service.agent_visible_root,
        code_graph=base_service.code_graph,
        canonical_store=store,
        contexts={(contexts["C4"].run_id, contexts["C4"].condition_id): contexts["C4"]},
        git_runner=FakeReadOnlyGitRunner(
            root=base_service.agent_visible_root,
            commit="source-commit",
        ),
    )

    response = service.call_tool(
        "retrieve_for_state",
        {
            "routing_mode": "gated",
            "top_k": 10,
            "state": {
                "facts": ["rollout=stable", "release=retired"],
                "focus": "deployment routing operation=halted",
            },
        },
        contexts["C4"],
    )

    cards = response["result"]["cards"]
    assert [card["card_id"] for card in cards] == ["stable-release"]
    assert cards[0]["applicability"] == ["rollout=stable"]
    assert cards[0]["invalid_when"] == []
    assert cards[0]["matching_reason"]
    assert cards[0]["gated_decision"]["included"] is True
    decisions = {item["card_id"]: item for item in response["result"]["gated_decisions"]}
    assert decisions["canary-only"]["included"] is False
    assert decisions["retired-release"]["included"] is False
    assert decisions["halted-operation"]["included"] is False


def test_c4_requires_free_text_applicability_support_and_keeps_empty_applicability(
    tmp_path: Path,
) -> None:
    base_service, contexts = _service(tmp_path)
    store = CanonicalStore(tmp_path / "conservative-gated-knowledge")
    store.write_quality_report(
        QualityReport(
            accepted=[
                _card(
                    "untrusted-only",
                    statement="request validation evidence",
                    applicability=["untrusted request"],
                ),
                _card(
                    "always-relevant",
                    statement="request validation evidence",
                ),
            ]
        )
    )
    service = KnowledgeMcpService(
        agent_visible_root=base_service.agent_visible_root,
        code_graph=base_service.code_graph,
        canonical_store=store,
        contexts={(contexts["C4"].run_id, contexts["C4"].condition_id): contexts["C4"]},
        git_runner=FakeReadOnlyGitRunner(
            root=base_service.agent_visible_root,
            commit="source-commit",
        ),
    )

    response = service.call_tool(
        "retrieve_for_state",
        {
            "routing_mode": "gated",
            "top_k": 10,
            "state": {"facts": ["trusted request"], "focus": "request validation"},
        },
        contexts["C4"],
    )

    assert [card["card_id"] for card in response["result"]["cards"]] == ["always-relevant"]
    decisions = {item["card_id"]: item for item in response["result"]["gated_decisions"]}
    assert decisions["untrusted-only"]["reason"] == "applicability_not_satisfied"
    assert decisions["always-relevant"]["included"] is True


def test_mcp_validates_inputs_snapshots_budgets_and_not_found_without_source_escape(
    tmp_path: Path,
) -> None:
    service, contexts = _service(tmp_path)

    invalid = service.call_tool("search_knowledge", {"query": "", "top_k": 0}, contexts["C2"])
    assert invalid["error"]["code"] == "invalid_input"
    mismatch = service.call_tool(
        "read_function",
        {"entity_id": "handler", "snapshot_hash": "other-snapshot"},
        contexts["C1"],
    )
    assert mismatch["error"]["code"] == "snapshot_mismatch"
    missing = service.call_tool(
        "get_knowledge_card", {"card_id": "missing"}, contexts["C2"]
    )
    assert missing["error"]["code"] == "not_found"
    escaped = service.call_tool(
        "read_source_file", {"path": "../ground_truth/answer.cpp"}, contexts["C0"]
    )
    assert escaped["error"]["code"] == "policy_denied"

    exhausted = service.call_tool("read_source_file", {"path": "handler.cpp"}, contexts["budget"])
    assert exhausted["error"]["code"] == "budget_exceeded"


def test_mcp_rejects_oversized_source_files_and_visible_trees_before_reads(tmp_path: Path) -> None:
    from knowledge_mcp.service import McpSecurityLimits

    large_root = tmp_path / "large"
    large_root.mkdir()
    (large_root / "large.cpp").write_text("x" * 33, encoding="utf-8")
    large_context = CapabilityContext("large-run", "C0", "agent")
    large_service = KnowledgeMcpService(
        agent_visible_root=large_root,
        contexts={(large_context.run_id, large_context.condition_id): large_context},
        security_limits=McpSecurityLimits(max_file_bytes=32),
    )
    assert large_service.call_tool(
        "read_source_file", {"path": "large.cpp"}, large_context
    )["error"]["code"] == "budget_exceeded"

    tree_root = tmp_path / "tree"
    tree_root.mkdir()
    (tree_root / "one.cpp").write_text("one", encoding="utf-8")
    (tree_root / "two.cpp").write_text("two", encoding="utf-8")
    tree_context = CapabilityContext("tree-run", "C0", "agent")
    tree_service = KnowledgeMcpService(
        agent_visible_root=tree_root,
        contexts={(tree_context.run_id, tree_context.condition_id): tree_context},
        security_limits=McpSecurityLimits(max_visible_files=1),
    )
    assert tree_service.call_tool(
        "read_source_file", {"path": "one.cpp"}, tree_context
    )["error"]["code"] == "budget_exceeded"

    byte_tree_root = tmp_path / "byte-tree"
    byte_tree_root.mkdir()
    (byte_tree_root / "one.cpp").write_text("four", encoding="utf-8")
    (byte_tree_root / "two.cpp").write_text("four", encoding="utf-8")
    byte_tree_context = CapabilityContext("byte-tree-run", "C0", "agent")
    byte_tree_service = KnowledgeMcpService(
        agent_visible_root=byte_tree_root,
        contexts={(byte_tree_context.run_id, byte_tree_context.condition_id): byte_tree_context},
        security_limits=McpSecurityLimits(max_visible_tree_bytes=7),
    )
    assert byte_tree_service.call_tool(
        "read_source_file", {"path": "one.cpp"}, byte_tree_context
    )["error"]["code"] == "budget_exceeded"


def test_mcp_enforces_graph_topk_and_response_serialization_limits(tmp_path: Path) -> None:
    from knowledge_mcp.service import McpSecurityLimits

    source_root = tmp_path / "limited-graph"
    source_root.mkdir()
    source = "void handler() {\n  validate();\n}\nbool validate() {\n  return true;\n}\n"
    (source_root / "handler.cpp").write_text(source, encoding="utf-8")
    graph = OpenAntAdapter(FakeOpenAntRunner()).index_repository(source_root)
    graph_context = CapabilityContext("graph-run", "C1", "agent")
    graph_service = KnowledgeMcpService(
        agent_visible_root=source_root,
        code_graph=graph,
        contexts={(graph_context.run_id, graph_context.condition_id): graph_context},
        git_runner=FakeReadOnlyGitRunner(root=source_root, commit="source-commit"),
        security_limits=McpSecurityLimits(max_graph_depth=1, max_graph_nodes=1),
    )
    assert graph_service.call_tool(
        "get_call_graph", {"entity_id": "handler", "depth": 2}, graph_context
    )["error"]["code"] == "budget_exceeded"
    assert graph_service.call_tool(
        "get_call_graph", {"entity_id": "handler", "node_limit": 2}, graph_context
    )["error"]["code"] == "budget_exceeded"

    top_k_root = tmp_path / "top-k"
    top_k_root.mkdir()
    (top_k_root / "source.cpp").write_text("int value;\n", encoding="utf-8")
    top_k_context = CapabilityContext("top-k-run", "C2", "agent")
    top_k_service = KnowledgeMcpService(
        agent_visible_root=top_k_root,
        contexts={(top_k_context.run_id, top_k_context.condition_id): top_k_context},
        security_limits=McpSecurityLimits(max_top_k=1),
    )
    assert top_k_service.call_tool(
        "search_knowledge", {"query": "value", "top_k": 2}, top_k_context
    )["error"]["code"] == "budget_exceeded"

    response_context = CapabilityContext("response-run", "C0", "agent")
    response_service = KnowledgeMcpService(
        agent_visible_root=top_k_root,
        contexts={(response_context.run_id, response_context.condition_id): response_context},
        security_limits=McpSecurityLimits(max_response_bytes=64),
    )
    assert response_service.call_tool(
        "read_source_file", {"path": "source.cpp"}, response_context
    )["error"]["code"] == "budget_exceeded"


def test_capability_context_mapping_requires_current_schema_version() -> None:
    with pytest.raises(ValueError, match="schema_version"):
        CapabilityContext.from_mapping(
            {
                "run_id": "run",
                "condition_id": "C0",
                "capability": "agent",
            }
        )
    with pytest.raises(ValueError, match="schema_version"):
        CapabilityContext.from_mapping(
            {
                "run_id": "run",
                "condition_id": "C0",
                "capability": "agent",
                "schema_version": "0.9",
            }
        )
    with pytest.raises(ValueError, match="schema_version"):
        CapabilityContext("run", "C0", "agent", schema_version="2.0")


def test_mcp_bounds_streamed_knowledge_file_card_line_and_query_sizes(tmp_path: Path) -> None:
    from knowledge_mcp.service import McpSecurityLimits

    source_root = tmp_path / "agent-visible"
    source_root.mkdir()
    (source_root / "source.cpp").write_text("int value;\n", encoding="utf-8")
    context = CapabilityContext("knowledge-run", "C2", "agent")
    raw_card = {
        "card_id": "oversized",
        "statement": "x" * 256,
        "knowledge_type": "rule",
        "applicability": [],
        "invalid_when": [],
        "evidence_required": [],
        "recommended_actions": [],
        "source_refs": [],
        "confidence": 0.9,
        "model_id": "offline",
        "prompt_id": "prompt",
        "prompt_hash": "hash",
        "schema_version": "1.0",
    }
    serialized_card = json.dumps(raw_card) + "\n"
    store = CanonicalStore(tmp_path / "knowledge")
    store.cards_dir.mkdir(parents=True)
    (store.cards_dir / "accepted.jsonl").write_text(serialized_card, encoding="utf-8")
    contexts = {(context.run_id, context.condition_id): context}

    oversized_file = KnowledgeMcpService(
        agent_visible_root=source_root,
        canonical_store=store,
        contexts=contexts,
        security_limits=McpSecurityLimits(max_knowledge_file_bytes=32),
    )
    assert oversized_file.call_tool(
        "search_knowledge", {"query": "x"}, context
    )["error"]["code"] == "budget_exceeded"

    oversized_line = KnowledgeMcpService(
        agent_visible_root=source_root,
        canonical_store=store,
        contexts=contexts,
        security_limits=McpSecurityLimits(
            max_knowledge_file_bytes=4096,
            max_knowledge_line_bytes=32,
            max_knowledge_card_bytes=4096,
        ),
    )
    assert oversized_line.call_tool(
        "search_knowledge", {"query": "x"}, context
    )["error"]["code"] == "budget_exceeded"

    oversized_card = KnowledgeMcpService(
        agent_visible_root=source_root,
        canonical_store=store,
        contexts=contexts,
        security_limits=McpSecurityLimits(
            max_knowledge_file_bytes=4096,
            max_knowledge_line_bytes=4096,
            max_knowledge_card_bytes=32,
        ),
    )
    assert oversized_card.call_tool(
        "search_knowledge", {"query": "x"}, context
    )["error"]["code"] == "budget_exceeded"

    oversized_query = KnowledgeMcpService(
        agent_visible_root=source_root,
        contexts=contexts,
        security_limits=McpSecurityLimits(max_knowledge_query_bytes=8),
    )
    assert oversized_query.call_tool(
        "search_knowledge", {"query": "x" * 9}, context
    )["error"]["code"] == "budget_exceeded"


def test_retrieve_gates_only_ranked_top_k_candidates_in_original_order(tmp_path: Path) -> None:
    from knowledge_mcp.service import McpSecurityLimits

    base_service, contexts = _service(tmp_path)
    base_service.canonical_store.write_quality_report(
        QualityReport(
            accepted=[
                _card("card-{:02d}".format(index), statement="request validation evidence")
                for index in range(12)
            ]
        )
    )
    service = KnowledgeMcpService(
        agent_visible_root=base_service.agent_visible_root,
        code_graph=base_service.code_graph,
        canonical_store=base_service.canonical_store,
        contexts={(contexts["C4"].run_id, contexts["C4"].condition_id): contexts["C4"]},
        git_runner=FakeReadOnlyGitRunner(
            root=base_service.agent_visible_root,
            commit="source-commit",
        ),
        security_limits=McpSecurityLimits(
            max_top_k=2,
            max_gated_decision_summaries=3,
            max_response_bytes=4096,
        ),
    )

    response = service.call_tool(
        "retrieve_for_state",
        {
            "routing_mode": "gated",
            "top_k": 2,
            "state": {"facts": ["untrusted request"], "focus": "request validation"},
        },
        contexts["C4"],
    )

    assert [card["card_id"] for card in response["result"]["cards"]] == ["card-00", "card-01"]
    assert [
        (decision["rank"], decision["card_id"])
        for decision in response["result"]["gated_decisions"]
    ] == [(1, "card-00"), (2, "card-01")]
    assert response["result"]["gated_decisions_truncated"] is False
