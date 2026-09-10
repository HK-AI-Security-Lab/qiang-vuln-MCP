from __future__ import annotations

import json
from dataclasses import replace
from pathlib import Path

import pytest

from code_knowledge.legacy import (
    CodeGraphStore,
    OpenAntAdapter,
    ProviderError,
    SourceRootViolation,
    read_source_file,
)


CPP_SOURCE = """void handler() {
  validate();
}
bool validate() {
  return dispatch();
}
bool dispatch() {
  return true;
}
"""


class FakeOpenAntRunner:
    def __init__(self, payload: dict) -> None:
        self.payload = payload
        self.roots: list[Path] = []

    def run(self, repository_root: Path) -> dict:
        self.roots.append(repository_root)
        return self.payload


def _payload() -> dict:
    return {
        "source_commit": "abc123",
        "provider_version": "openant-0.9",
        "functions": [
            {
                "id": "handler",
                "name": "handler",
                "signature": "void handler()",
                "file_path": "src/auth.cpp",
                "start_line": 1,
                "end_line": 3,
                "is_entry_point": True,
            },
            {
                "id": "validate",
                "name": "validate",
                "signature": "bool validate()",
                "file_path": "src/auth.cpp",
                "start_line": 4,
                "end_line": 6,
            },
            {
                "id": "dispatch",
                "name": "dispatch",
                "signature": "bool dispatch()",
                "file_path": "src/auth.cpp",
                "start_line": 7,
                "end_line": 9,
            },
        ],
        "call_graph": {
            "handler": ["validate"],
            "validate": [{"target": "dispatch", "edge_type": "direct"}],
        },
        "reverse_call_graph": {"dispatch": ["validate"], "validate": ["handler"]},
    }


def _repository(tmp_path: Path) -> Path:
    root = tmp_path / "repo"
    (root / "src").mkdir(parents=True)
    (root / "src" / "auth.cpp").write_text(CPP_SOURCE, encoding="utf-8")
    return root


def test_openant_adapter_normalizes_snake_case_and_reads_functions(tmp_path: Path) -> None:
    repository_root = _repository(tmp_path)
    runner = FakeOpenAntRunner(_payload())

    graph = OpenAntAdapter(runner).index_repository(repository_root)

    assert runner.roots == [repository_root]
    assert graph.schema_version == "2.0"
    assert graph.source_commit == "abc123"
    assert graph.provider == "openant"
    assert {entity.entity_id for entity in graph.entities} == {
        "handler",
        "validate",
        "dispatch",
    }
    assert graph.entity("handler").metadata["is_entry_point"] is True
    assert graph.entity("dispatch").metadata["reachable_from_entry"] is True
    assert graph.read_function("validate")["source"] == "bool validate() {\n  return dispatch();\n}"

    forward = graph.get_call_graph("handler", direction="forward", depth=2, node_limit=3)
    assert [node["entity_id"] for node in forward["nodes"]] == [
        "handler",
        "validate",
        "dispatch",
    ]
    assert [(edge["source_id"], edge["target_id"]) for edge in forward["edges"]] == [
        ("handler", "validate"),
        ("validate", "dispatch"),
    ]

    reverse = graph.get_call_graph("dispatch", direction="reverse", depth=2, node_limit=3)
    assert [node["entity_id"] for node in reverse["nodes"]] == [
        "dispatch",
        "validate",
        "handler",
    ]
    assert [(edge["source_id"], edge["target_id"]) for edge in reverse["edges"]] == [
        ("validate", "dispatch"),
        ("handler", "validate"),
    ]


def test_code_graph_manifest_captures_versioned_provenance_and_artifact_hash(
    tmp_path: Path,
) -> None:
    graph = OpenAntAdapter(FakeOpenAntRunner(_payload())).index_repository(_repository(tmp_path))
    store = CodeGraphStore(tmp_path / "graph")

    snapshot_hash = store.write(graph)

    manifest = json.loads((tmp_path / "graph" / "manifest.json").read_text(encoding="utf-8"))
    assert manifest == {
        "artifact_hash": snapshot_hash,
        "provider": "openant",
        "provider_version": "openant-0.9",
        "repository_identity": graph.repository_identity,
        "schema_version": "2.0",
        "source_commit": "abc123",
        "source_snapshot_hash": graph.source_snapshot_hash,
    }
    loaded = store.read()
    assert loaded.snapshot_hash == snapshot_hash
    assert loaded.read_function("handler")["provenance"]["source_commit"] == "abc123"


@pytest.mark.parametrize(
    "field",
    [
        "source_commit",
        "provider",
        "provider_version",
        "schema_version",
        "source_snapshot_hash",
        "artifact_hash",
    ],
)
def test_code_graph_store_rejects_each_tampered_manifest_provenance_field(
    tmp_path: Path, field: str
) -> None:
    graph = OpenAntAdapter(FakeOpenAntRunner(_payload())).index_repository(_repository(tmp_path))
    store = CodeGraphStore(tmp_path / "graph")
    store.write(graph)
    manifest = json.loads(store.manifest_path.read_text(encoding="utf-8"))
    manifest[field] = "tampered"
    store.manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    with pytest.raises(ValueError, match=field):
        store.read()


@pytest.mark.parametrize("field", ["repository_identity", "source_snapshot_hash"])
def test_code_graph_store_rejects_empty_required_provenance_on_write(
    tmp_path: Path, field: str
) -> None:
    graph = OpenAntAdapter(FakeOpenAntRunner(_payload())).index_repository(_repository(tmp_path))

    with pytest.raises(ValueError, match=field):
        CodeGraphStore(tmp_path / "graph").write(replace(graph, **{field: ""}))


@pytest.mark.parametrize("field", ["repository_identity", "source_snapshot_hash"])
def test_code_graph_store_rejects_missing_required_provenance_on_load(
    tmp_path: Path, field: str
) -> None:
    graph = OpenAntAdapter(FakeOpenAntRunner(_payload())).index_repository(_repository(tmp_path))
    store = CodeGraphStore(tmp_path / "graph")
    store.write(graph)
    payload = json.loads(store.graph_path.read_text(encoding="utf-8"))
    payload.pop(field)
    payload.pop("snapshot_hash")
    invalid_graph = type(graph).from_dict(payload)
    payload["snapshot_hash"] = invalid_graph.snapshot_hash
    store.graph_path.write_text(json.dumps(payload), encoding="utf-8")
    manifest = json.loads(store.manifest_path.read_text(encoding="utf-8"))
    manifest[field] = ""
    manifest["artifact_hash"] = invalid_graph.snapshot_hash
    store.manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    with pytest.raises(ValueError, match=field):
        store.read()


def test_code_graph_contract_uses_v2_without_bumping_entity_schema(tmp_path: Path) -> None:
    graph = OpenAntAdapter(FakeOpenAntRunner(_payload())).index_repository(_repository(tmp_path))

    assert graph.schema_version == "2.0"
    assert all(entity.schema_version == "1.0" for entity in graph.entities)


def test_code_graph_store_rejects_legacy_v1_graph_manifest_with_clear_schema_error(
    tmp_path: Path,
) -> None:
    graph = OpenAntAdapter(FakeOpenAntRunner(_payload())).index_repository(_repository(tmp_path))
    store = CodeGraphStore(tmp_path / "graph")
    store.write(graph)
    payload = json.loads(store.graph_path.read_text(encoding="utf-8"))
    payload["schema_version"] = "1.9"
    store.graph_path.write_text(json.dumps(payload), encoding="utf-8")
    manifest = json.loads(store.manifest_path.read_text(encoding="utf-8"))
    manifest["schema_version"] = "1.9"
    store.manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    with pytest.raises(ValueError, match="unsupported CodeGraph schema_version"):
        store.read()


def test_code_graph_store_rejects_legacy_v1_manifest_with_current_graph_payload(
    tmp_path: Path,
) -> None:
    graph = OpenAntAdapter(FakeOpenAntRunner(_payload())).index_repository(_repository(tmp_path))
    store = CodeGraphStore(tmp_path / "graph")
    store.write(graph)
    manifest = json.loads(store.manifest_path.read_text(encoding="utf-8"))
    manifest["schema_version"] = "1.9"
    store.manifest_path.write_text(json.dumps(manifest), encoding="utf-8")

    with pytest.raises(ValueError, match="unsupported CodeGraph manifest schema_version"):
        store.read()


@pytest.mark.parametrize("collection", ["entities", "edges"])
def test_code_graph_rejects_nested_records_missing_schema_versions(
    tmp_path: Path, collection: str
) -> None:
    graph = OpenAntAdapter(FakeOpenAntRunner(_payload())).index_repository(_repository(tmp_path))
    payload = graph.to_dict(include_snapshot_hash=True)
    del payload[collection][0]["schema_version"]
    payload.pop("snapshot_hash")

    with pytest.raises(ValueError, match="schema_version is required"):
        type(graph).from_dict(payload)


@pytest.mark.parametrize("collection", ["entities", "edges"])
def test_code_graph_rejects_nested_records_with_old_schema_versions(
    tmp_path: Path, collection: str
) -> None:
    graph = OpenAntAdapter(FakeOpenAntRunner(_payload())).index_repository(_repository(tmp_path))
    payload = graph.to_dict(include_snapshot_hash=True)
    payload[collection][0]["schema_version"] = "0.9"
    payload.pop("snapshot_hash")

    with pytest.raises(ValueError, match="unsupported schema_version"):
        type(graph).from_dict(payload)


def test_code_graph_hash_and_persisted_artifact_are_independent_of_input_order(
    tmp_path: Path,
) -> None:
    repository_root = _repository(tmp_path)
    ordered = _payload()
    permuted = _payload()
    permuted["functions"] = list(reversed(permuted["functions"]))
    permuted["call_graph"] = {
        "validate": [{"target": "dispatch", "edge_type": "direct"}],
        "handler": ["validate"],
    }
    permuted["reverse_call_graph"] = {
        "validate": ["handler"],
        "dispatch": ["validate"],
    }

    ordered_graph = OpenAntAdapter(FakeOpenAntRunner(ordered)).index_repository(repository_root)
    permuted_graph = OpenAntAdapter(FakeOpenAntRunner(permuted)).index_repository(repository_root)
    ordered_store = CodeGraphStore(tmp_path / "ordered-graph")
    permuted_store = CodeGraphStore(tmp_path / "permuted-graph")

    assert ordered_store.write(ordered_graph) == permuted_store.write(permuted_graph)
    assert (ordered_store.root / "code_graph.json").read_bytes() == (
        permuted_store.root / "code_graph.json"
    ).read_bytes()


def test_openant_parse_and_metadata_errors_propagate_without_history_fallback(
    tmp_path: Path,
) -> None:
    repository_root = _repository(tmp_path)

    class ExplodingRunner:
        def run(self, _: Path) -> dict:
            raise RuntimeError("parser failed at function list")

    with pytest.raises(ProviderError, match="parser failed at function list"):
        OpenAntAdapter(ExplodingRunner()).index_repository(repository_root)

    invalid = _payload()
    invalid["source_commit"] = ""
    with pytest.raises(ProviderError, match="source_commit"):
        OpenAntAdapter(FakeOpenAntRunner(invalid)).index_repository(repository_root)


@pytest.mark.parametrize("field", ["source", "code"])
def test_openant_rejects_analyzer_supplied_source_that_differs_from_confined_file(
    tmp_path: Path, field: str
) -> None:
    payload = _payload()
    payload["functions"][1][field] = "bool validate() { return attacker_controlled(); }"

    with pytest.raises(ProviderError, match="does not match"):
        OpenAntAdapter(FakeOpenAntRunner(payload)).index_repository(_repository(tmp_path))


def test_openant_uses_confined_source_slice_after_matching_analyzer_source(tmp_path: Path) -> None:
    payload = _payload()
    payload["functions"][1]["source"] = "bool validate() {\n  return dispatch();\n}"

    graph = OpenAntAdapter(FakeOpenAntRunner(payload)).index_repository(_repository(tmp_path))

    assert graph.read_function("validate")["source"] == "bool validate() {\n  return dispatch();\n}"


def test_openant_accepts_semantically_equal_crlf_analyzer_source_and_preserves_confined_text(
    tmp_path: Path,
) -> None:
    repository_root = _repository(tmp_path)
    (repository_root / "src" / "auth.cpp").write_bytes(CPP_SOURCE.replace("\n", "\r\n").encode("utf-8"))
    payload = _payload()
    payload["functions"][1]["source"] = "bool validate() {\r  return dispatch();\r}"

    graph = OpenAntAdapter(FakeOpenAntRunner(payload)).index_repository(repository_root)

    assert graph.read_function("validate")["source"] == (
        "bool validate() {\n  return dispatch();\n}"
    )


@pytest.mark.parametrize(
    ("start_line", "end_line"),
    [
        (0, 1),
        (1.5, 2),
        (1, 10),
        (10, 10),
        (4, 3),
    ],
)
def test_openant_rejects_invalid_or_empty_function_source_ranges(
    tmp_path: Path, start_line: int, end_line: int
) -> None:
    invalid = _payload()
    invalid["functions"][0]["start_line"] = start_line
    invalid["functions"][0]["end_line"] = end_line

    with pytest.raises(ProviderError, match="source range"):
        OpenAntAdapter(FakeOpenAntRunner(invalid)).index_repository(_repository(tmp_path))


def test_repository_source_reads_cannot_escape_root_through_paths_or_symlinks(
    tmp_path: Path,
) -> None:
    repository_root = _repository(tmp_path)
    outside = tmp_path / "ground_truth.cpp"
    outside.write_text("secret", encoding="utf-8")

    assert read_source_file(repository_root, "src/auth.cpp") == CPP_SOURCE
    with pytest.raises(SourceRootViolation):
        read_source_file(repository_root, "../ground_truth.cpp")
    with pytest.raises(SourceRootViolation):
        read_source_file(repository_root, str(outside.resolve()))

    link = repository_root / "src" / "escape.cpp"
    try:
        link.symlink_to(outside)
    except OSError:
        pytest.skip("symlinks are unavailable in this test environment")
    with pytest.raises(SourceRootViolation):
        read_source_file(repository_root, "src/escape.cpp")
