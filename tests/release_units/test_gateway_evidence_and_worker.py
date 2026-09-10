from __future__ import annotations

import json
from pathlib import Path

import pytest

from dig_mcp_gateway import (
    EvidenceRegistry,
    EvidenceRegistryError,
    SecurityIntelligenceConfig,
    SecurityIntelligenceSession,
    SessionLifecycleError,
    ToolDefinition,
    tool_result,
)


def _evidence(evidence_id: str = "ev_test", *, summary: str = "reachable sink"):
    return {
        "schema_version": "1.0",
        "evidence_id": evidence_id,
        "kind": "call_path",
        "summary": summary,
        "locations": [
            {
                "path": "src/example.c",
                "start_line": 10,
                "end_line": 12,
            }
        ],
        "data": {"source": "request", "sink": "memcpy"},
        "provenance": {"index_id": "idx_test", "analyzer": "joern"},
    }


def test_evidence_registry_is_durable_and_rejects_id_reuse(tmp_path: Path) -> None:
    path = tmp_path / "registry.jsonl"
    registry = EvidenceRegistry(path)

    first = registry.record(_evidence(), service="security-code-mcp")
    duplicate = registry.record(_evidence(), service="security-code-mcp")

    assert first == duplicate
    assert len(registry) == 1
    assert registry.reference("ev_test", role="supports").role == "supports"
    assert EvidenceRegistry(path).get("ev_test")["summary"] == "reachable sink"
    assert len(path.read_text(encoding="utf-8").splitlines()) == 1

    with pytest.raises(EvidenceRegistryError, match="different content"):
        registry.record(
            _evidence(summary="different evidence"),
            service="security-code-mcp",
        )


class _Worker:
    instances = []

    def __init__(self, **kwargs) -> None:
        self.kwargs = kwargs
        self.session_path = Path(kwargs["run_root"]) / "session.json"
        self.started = False
        self.closed = False
        self.__class__.instances.append(self)

    def start(self) -> Path:
        self.session_path.parent.mkdir(parents=True, exist_ok=True)
        self.session_path.write_text('{}\n', encoding="utf-8")
        self.started = True
        return self.session_path

    def metadata(self):
        return {
            "state": "running" if self.started and not self.closed else "closed",
            "session_path": str(self.session_path),
        }

    def close(self, *, suppress_errors: bool = False) -> None:
        self.closed = True


class _Gateway:
    def __init__(self, service: str, tool: str) -> None:
        self.service = service
        self.tool = tool
        self.closed = False

    @property
    def gateway_name(self) -> str:
        return self.service

    def list_tools(self):
        return (ToolDefinition(self.tool),)

    def call_tool(self, name, arguments):
        result = {"arguments": dict(arguments)}
        if self.service == "security-code-mcp":
            result["evidence"] = [_evidence()]
        return tool_result(name, ok=True, result=result)

    def metadata(self, tool_name=None):
        return {"service": self.service, "transport": "fake"}

    def close(self) -> None:
        self.closed = True


def _session_config(tmp_path: Path) -> SecurityIntelligenceConfig:
    repository = tmp_path / "repo"
    repository.mkdir()
    document = tmp_path / "security.md"
    document.write_text("# Security\nValidate input.\n", encoding="utf-8")
    return SecurityIntelligenceConfig(
        repository_root=repository,
        workspace_root=tmp_path / "workspace",
        document_paths=(document,),
        run_id="shared-worker-test",
        operational_memory_enabled=False,
    )


def _code_preparer(config, run_id, run_root):
    return "idx_" + "a" * 64, "b" * 40, True


def _document_preparer(config, workspace):
    index = workspace / "documents.json"
    manifest = workspace / "documents-manifest.json"
    index.parent.mkdir(parents=True, exist_ok=True)
    index.write_text('{"schema_version":"1.0","sections":[]}\n', encoding="utf-8")
    manifest.write_text('{"schema_version":"1.0"}\n', encoding="utf-8")
    return index, manifest, True


def test_session_owns_shared_worker_and_captures_evidence(tmp_path: Path) -> None:
    _Worker.instances.clear()
    servers = []

    def factory(server, config):
        servers.append(server)
        if "security_code_mcp.stdio" in server.args:
            return _Gateway("security-code-mcp", "find_paths")
        return _Gateway("document-knowledge-mcp", "search_documents")

    session = SecurityIntelligenceSession(
        _session_config(tmp_path),
        code_preparer=_code_preparer,
        document_preparer=_document_preparer,
        gateway_factory=factory,
        joern_worker_factory=_Worker,
    )

    with session:
        worker = _Worker.instances[0]
        code_server = next(
            server for server in servers if "security_code_mcp.stdio" in server.args
        )
        assert worker.started
        assert "--joern-session-file" in code_server.args
        assert str(worker.session_path) in code_server.args
        assert session.call_tool("find_paths", {"source": "request"})["ok"]
        assert session.last_evidence_references[0].evidence_id == "ev_test"
        assert session.last_evidence_references[0].service == "security-code-mcp"
        assert session.evidence_registry.get("ev_test")["kind"] == "call_path"

    assert worker.closed
    manifest = json.loads(
        session.prepared.session_manifest_path.read_text(encoding="utf-8")
    )
    assert manifest["code_runtime"]["mode"] == "shared"
    assert manifest["evidence_registry"]["evidence_count"] == 1


def test_session_closes_shared_worker_when_document_gateway_fails(tmp_path: Path) -> None:
    _Worker.instances.clear()
    calls = 0

    def factory(server, config):
        nonlocal calls
        calls += 1
        if calls == 1:
            return _Gateway("security-code-mcp", "find_paths")
        raise RuntimeError("document gateway failed")

    session = SecurityIntelligenceSession(
        _session_config(tmp_path),
        code_preparer=_code_preparer,
        document_preparer=_document_preparer,
        gateway_factory=factory,
        joern_worker_factory=_Worker,
    )

    with pytest.raises(SessionLifecycleError, match="failed to start"):
        session.start()

    assert _Worker.instances[0].closed
    assert session.state == "failed"
