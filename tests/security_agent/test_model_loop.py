from __future__ import annotations

from code_knowledge.security_contracts import (
    EvidenceBundle,
    IndexManifest,
    SecurityConclusion,
    SecurityEvidence,
    SourceSpan,
)
from security_agent import (
    LocalServiceToolGateway,
    SecurityAgentRunner,
    SecurityAgentTask,
    ToolCall,
)
from security_code_mcp import SecurityCodeMcpService, SecurityMcpContext


class FakeProvider:
    provider_name = "fake"
    provider_version = "1"

    def __init__(self) -> None:
        self.manifest_value = IndexManifest.create(
            provider="fake",
            provider_version="1",
            repository_identity="repo",
            source_commit="a" * 40,
            source_snapshot_hash="b" * 64,
            artifact_hash="c" * 64,
        )

    def index(self, request):
        return self.manifest_value

    def manifest(self, index_id):
        return self.manifest_value

    def query(self, query):
        evidence = SecurityEvidence.create(
            index_id=query.index_id,
            query_id=query.query_id,
            kind=query.kind,
            summary="observed {}".format(query.kind),
            locations=(SourceSpan(path="stub.cpp", start_line=1, end_line=5),),
            data={},
            provenance={"provider": "fake"},
        )
        return EvidenceBundle(query=query, evidence=(evidence,))


class AdaptiveBackend:
    def decide(self, state):
        if not state.steps:
            return ToolCall("find_symbols", {"pattern": "OnRemoteRequest"})
        if len(state.steps) == 1:
            symbol = state.steps[0].response["result"]["evidence"][0]["summary"]
            assert symbol == "observed find_symbols"
            return ToolCall("get_control_flow", {"symbol": "OnRemoteRequest"})
        return SecurityConclusion(
            verdict="vulnerable",
            rationale="The observed control-flow evidence supports the finding.",
            evidence_ids=state.evidence_ids,
        )


def test_model_selects_tools_iteratively_and_conclusion_uses_observed_evidence() -> None:
    provider = FakeProvider()
    context = SecurityMcpContext("agent-run", provider.manifest_value.index_id, tool_budget=5)
    service = SecurityCodeMcpService(
        provider=provider,
        contexts={(context.run_id, context.index_id): context},
    )
    result = SecurityAgentRunner(
        gateway=LocalServiceToolGateway(service, context),
        backend=AdaptiveBackend(),
    ).run(SecurityAgentTask("case-001", "Check whether request dispatch is protected."))

    assert [step.action.name for step in result.steps] == [
        "find_symbols",
        "get_control_flow",
    ]
    assert result.conclusion.verdict == "vulnerable"
    assert len(result.conclusion.evidence_ids) == 2
