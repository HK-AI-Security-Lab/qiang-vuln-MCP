from __future__ import annotations

from dataclasses import replace

import pytest

from code_knowledge.provider import SecurityCodeProvider
from code_knowledge.security_contracts import (
    EvidenceBundle,
    IndexManifest,
    IndexRequest,
    SecurityConclusion,
    SecurityEvidence,
    SecurityQuery,
    SourceSpan,
)


def _manifest() -> IndexManifest:
    return IndexManifest.create(
        provider="joern",
        provider_version="4.0.258",
        repository_identity="github.com/example/useriam",
        source_commit="a" * 40,
        source_snapshot_hash="b" * 64,
        artifact_hash="c" * 64,
        image_digest="sha256:" + "d" * 64,
    )


def test_index_request_is_bounded_and_normalizes_paths() -> None:
    request = IndexRequest(
        repository_root="C:/work/useriam",
        expected_commit="a" * 40,
        languages=("cpp", "c"),
        include_paths=("services\\pin_auth", "interfaces/inner_api"),
        exclude_paths=("out",),
        max_source_files=2_000,
        max_source_bytes=50_000_000,
    )

    assert request.include_paths == ("services/pin_auth", "interfaces/inner_api")
    assert request.to_dict()["repository_root"] == "C:/work/useriam"

    with pytest.raises(ValueError, match="relative"):
        replace(request, include_paths=("../ground_truth",))
    with pytest.raises(ValueError, match="max_source_files"):
        replace(request, max_source_files=0)


def test_index_manifest_has_stable_content_derived_identity_and_round_trips() -> None:
    first = _manifest()
    second = IndexManifest.create(
        artifact_hash="c" * 64,
        source_snapshot_hash="b" * 64,
        source_commit="a" * 40,
        repository_identity="github.com/example/useriam",
        provider_version="4.0.258",
        provider="joern",
        image_digest="sha256:" + "d" * 64,
    )

    assert first.index_id == second.index_id
    assert first.index_id.startswith("idx_")
    assert IndexManifest.from_dict(first.to_dict()) == first

    payload = first.to_dict()
    payload["artifact_hash"] = "e" * 64
    with pytest.raises(ValueError, match="index_id"):
        IndexManifest.from_dict(payload)


@pytest.mark.parametrize(
    "kind",
    ["find_symbols", "read_symbol", "call_graph", "control_flow", "data_flow"],
)
def test_security_query_has_an_allowlisted_kind_and_stable_id(kind: str) -> None:
    query = SecurityQuery.create(
        index_id=_manifest().index_id,
        kind=kind,
        arguments={"symbol": "OnRemoteRequest", "direction": "forward"},
        max_results=25,
        max_depth=4,
    )

    reordered = SecurityQuery.create(
        index_id=_manifest().index_id,
        kind=kind,
        arguments={"direction": "forward", "symbol": "OnRemoteRequest"},
        max_results=25,
        max_depth=4,
    )
    assert query.query_id == reordered.query_id
    assert SecurityQuery.from_dict(query.to_dict()) == query


def test_security_query_rejects_uncontrolled_or_unbounded_requests() -> None:
    with pytest.raises(ValueError, match="unsupported query kind"):
        SecurityQuery.create(
            index_id=_manifest().index_id,
            kind="raw_cpgql",
            arguments={"query": "cpg.all.toJson"},
        )
    with pytest.raises(ValueError, match="max_results"):
        SecurityQuery.create(
            index_id=_manifest().index_id,
            kind="find_symbols",
            arguments={},
            max_results=10_001,
        )
    with pytest.raises(ValueError, match="JSON-compatible"):
        SecurityQuery.create(
            index_id=_manifest().index_id,
            kind="find_symbols",
            arguments={"bad": object()},
        )


def test_evidence_id_is_stable_and_tied_to_query_index_and_source_locations() -> None:
    query = SecurityQuery.create(
        index_id=_manifest().index_id,
        kind="data_flow",
        arguments={"source": "ReadInterfaceToken", "sink": "HandlePinAuth"},
    )
    span = SourceSpan(
        path="services/pin_auth/pin_auth_stub.cpp",
        start_line=73,
        end_line=79,
        symbol="PinAuthStub::OnRemoteRequest",
    )
    evidence = SecurityEvidence.create(
        index_id=query.index_id,
        query_id=query.query_id,
        kind="data_flow_path",
        summary="Interface token reaches request dispatch without a descriptor guard.",
        locations=(span,),
        data={"path_nodes": ["ReadInterfaceToken", "HandlePinAuth"]},
        provenance={"provider": "joern", "source_commit": "a" * 40},
    )
    same = SecurityEvidence.create(
        index_id=query.index_id,
        query_id=query.query_id,
        kind="data_flow_path",
        summary="Interface token reaches request dispatch without a descriptor guard.",
        locations=(span,),
        data={"path_nodes": ["ReadInterfaceToken", "HandlePinAuth"]},
        provenance={"source_commit": "a" * 40, "provider": "joern"},
    )

    assert evidence.evidence_id == same.evidence_id
    assert evidence.evidence_id.startswith("ev_")
    assert SecurityEvidence.from_dict(evidence.to_dict()) == evidence

    payload = evidence.to_dict()
    payload["summary"] = "tampered"
    with pytest.raises(ValueError, match="evidence_id"):
        SecurityEvidence.from_dict(payload)


def test_evidence_bundle_enforces_query_ownership_and_unique_ids() -> None:
    query = SecurityQuery.create(
        index_id=_manifest().index_id,
        kind="read_symbol",
        arguments={"symbol": "OnRemoteRequest"},
    )
    evidence = SecurityEvidence.create(
        index_id=query.index_id,
        query_id=query.query_id,
        kind="source",
        summary="OnRemoteRequest implementation",
        locations=(SourceSpan(path="stub.cpp", start_line=1, end_line=8),),
        data={"source": "int OnRemoteRequest() { return 0; }"},
        provenance={"provider": "joern"},
    )
    bundle = EvidenceBundle(query=query, evidence=(evidence,), truncated=False)

    assert bundle.evidence_ids == (evidence.evidence_id,)
    assert EvidenceBundle.from_dict(bundle.to_dict()) == bundle
    with pytest.raises(ValueError, match="duplicate"):
        EvidenceBundle(query=query, evidence=(evidence, evidence))
    other_query = SecurityQuery.create(
        index_id=query.index_id,
        kind="read_symbol",
        arguments={"symbol": "OtherSymbol"},
    )
    foreign_evidence = SecurityEvidence.create(
        index_id=other_query.index_id,
        query_id=other_query.query_id,
        kind="source",
        summary="Other implementation",
        locations=(SourceSpan(path="other.cpp", start_line=1, end_line=2),),
        provenance={"provider": "joern"},
    )
    with pytest.raises(ValueError, match="query"):
        EvidenceBundle(
            query=query,
            evidence=(foreign_evidence,),
        )


def test_security_conclusion_can_only_make_a_definite_claim_with_evidence() -> None:
    conclusion = SecurityConclusion(
        verdict="vulnerable",
        rationale="Dispatch is reachable before the descriptor is validated.",
        evidence_ids=("ev_123", "ev_456"),
    )

    assert SecurityConclusion.from_dict(conclusion.to_dict()) == conclusion
    with pytest.raises(ValueError, match="evidence"):
        SecurityConclusion(verdict="protected", rationale="guarded", evidence_ids=())
    assert SecurityConclusion(
        verdict="inconclusive", rationale="insufficient paths", evidence_ids=()
    ).verdict == "inconclusive"


def test_provider_protocol_is_structural_and_uses_contract_types() -> None:
    class FakeProvider:
        provider_name = "fake"
        provider_version = "1"

        def index(self, request: IndexRequest) -> IndexManifest:
            return _manifest()

        def query(self, query: SecurityQuery) -> EvidenceBundle:
            return EvidenceBundle(query=query, evidence=())

    assert isinstance(FakeProvider(), SecurityCodeProvider)
