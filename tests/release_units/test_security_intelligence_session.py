from __future__ import annotations

import json
from pathlib import Path

import pytest

from dig_mcp_gateway import (
    DEFAULT_MCP_ENVIRONMENT_ALLOWLIST,
    SecurityIntelligenceConfig,
    SecurityIntelligenceSession,
    SessionLifecycleError,
    SessionPreparationError,
    ToolDefinition,
    tool_result,
)
from knowledge.document_contracts import FetchResponse
from execution_audit import FailureFingerprint, RunbookLifecyclePolicy, RunbookRegistry
from knowledge.documents import HierarchicalDocumentIndex


class _FakeGateway:
    def __init__(self, name: str, tool: str) -> None:
        self._name = name
        self._tools = (ToolDefinition(tool),)
        self.closed = False

    @property
    def gateway_name(self) -> str:
        return self._name

    def list_tools(self):
        return self._tools

    def call_tool(self, name, arguments):
        return tool_result(name, ok=True, result={"arguments": dict(arguments)})

    def metadata(self, tool_name=None):
        return {"service": self._name, "transport": "fake"}

    def close(self):
        self.closed = True


def _config(tmp_path: Path, **overrides) -> SecurityIntelligenceConfig:
    repository = tmp_path / "repo"
    repository.mkdir(exist_ok=True)
    document = tmp_path / "security.md"
    document.write_text("# IPC\nValidate the interface token.\n", encoding="utf-8")
    values = {
        "repository_root": repository,
        "workspace_root": tmp_path / "workspace",
        "document_paths": (document,),
        "run_id": "session-test",
    }
    values.update(overrides)
    return SecurityIntelligenceConfig(**values)


class _Worker:
    def __init__(self, **kwargs) -> None:
        self.kwargs = kwargs
        self.session_path = Path(kwargs["run_root"]) / "session.json"
        self.closed = False

    def start(self) -> Path:
        self.session_path.parent.mkdir(parents=True, exist_ok=True)
        self.session_path.write_text("{}\n", encoding="utf-8")
        return self.session_path

    def metadata(self):
        return {"state": "running", "session_path": str(self.session_path)}

    def close(self, *, suppress_errors: bool = False) -> None:
        self.closed = True


def _code_preparer(config, run_id, run_root):
    return "idx_" + "a" * 64, "b" * 40, True


def _document_preparer(config, workspace):
    index = workspace / "prepared-documents.json"
    manifest = workspace / "prepared-documents-manifest.json"
    index.parent.mkdir(parents=True, exist_ok=True)
    index.write_text('{"schema_version":"1.0","sections":[]}\n', encoding="utf-8")
    manifest.write_text('{"schema_version":"1.0"}\n', encoding="utf-8")
    return index, manifest, True


def test_session_hides_ids_routes_tools_and_closes_both_children(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv("OPENAI_API_KEY", "must-not-reach-mcp")
    monkeypatch.setenv("OPENAI_BASE_URL", "https://model.example/v1")
    monkeypatch.setenv("PYTHONPATH", "/should-not-reach-mcp")
    gateways: list[_FakeGateway] = []
    servers = []

    def factory(server, config):
        servers.append(server)
        tool = "find_symbols" if "security_code_mcp.stdio" in server.args else "search_documents"
        gateway = _FakeGateway(tool.split("_")[0], tool)
        gateways.append(gateway)
        return gateway

    session = SecurityIntelligenceSession(
        _config(tmp_path),
        code_preparer=_code_preparer,
        document_preparer=_document_preparer,
        gateway_factory=factory,
        joern_worker_factory=_Worker,
    )

    with session as running:
        assert [tool.name for tool in running.list_tools()] == [
            "find_symbols",
            "search_documents",
        ]
        assert running.call_tool("find_symbols", {"pattern": "Stub"})["ok"]
        assert running.prepared.code_index_id.startswith("idx_")
        assert all("--run-id" in server.args for server in servers)
        assert any("--index-id" in server.args for server in servers)
        assert any("--index" in server.args for server in servers)
        assert all(server.inherit_env is False for server in servers)
        assert all(server.env is not None for server in servers)
        assert all(
            "openai_api_key" not in {name.casefold() for name in server.env}
            and "openai_base_url" not in {name.casefold() for name in server.env}
            and "pythonpath" not in {name.casefold() for name in server.env}
            for server in servers
        )
        assert running.metadata()["state"] == "running"

    assert session.state == "closed"
    assert all(gateway.closed for gateway in gateways)
    manifest = json.loads(session.prepared.session_manifest_path.read_text(encoding="utf-8"))
    assert manifest["status"] == "closed"
    assert manifest["budgets"] == {"code_tools": 12, "document_tools": 8}


def test_second_gateway_failure_closes_first_and_records_failure(tmp_path: Path) -> None:
    first = _FakeGateway("code", "find_symbols")
    calls = 0

    def factory(server, config):
        nonlocal calls
        calls += 1
        if calls == 1:
            return first
        raise RuntimeError("document process failed")

    session = SecurityIntelligenceSession(
        _config(tmp_path),
        code_preparer=_code_preparer,
        document_preparer=_document_preparer,
        gateway_factory=factory,
        joern_worker_factory=_Worker,
    )

    with pytest.raises(SessionLifecycleError, match="failed to start"):
        session.start()

    assert first.closed
    assert session.state == "failed"
    manifest = json.loads(session.prepared.session_manifest_path.read_text(encoding="utf-8"))
    assert manifest["status"] == "failed"
    assert "document process failed" in manifest["failure"]


def test_duplicate_run_id_never_overwrites_previous_manifest(tmp_path: Path) -> None:
    config = _config(tmp_path)
    first = SecurityIntelligenceSession(
        config,
        code_preparer=_code_preparer,
        document_preparer=_document_preparer,
    )
    first.prepare()
    original = first.prepared.session_manifest_path.read_bytes()

    second = SecurityIntelligenceSession(
        config,
        code_preparer=_code_preparer,
        document_preparer=_document_preparer,
    )
    with pytest.raises(SessionPreparationError, match="run_id already exists"):
        second.prepare()

    assert first.prepared.session_manifest_path.read_bytes() == original


def test_real_local_document_preparation_builds_and_reuses_index(tmp_path: Path) -> None:
    first = SecurityIntelligenceSession(
        _config(tmp_path), code_preparer=_code_preparer
    )
    prepared = first.prepare()
    index = HierarchicalDocumentIndex.read(prepared.document_index_path)

    assert len(index.sections) == 1
    assert prepared.reused_document_index is False
    first.close()

    second_config = _config(tmp_path, run_id="session-test-2")
    second = SecurityIntelligenceSession(
        second_config, code_preparer=_code_preparer
    )
    assert second.prepare().reused_document_index is True


def test_url_is_only_used_during_preparation_and_snapshot_is_persisted(tmp_path: Path) -> None:
    calls = []

    def fetcher(url, *, max_bytes, timeout_seconds):
        calls.append(url)
        return FetchResponse(
            url=url,
            status_code=200,
            headers={"Content-Type": "text/html; charset=utf-8"},
            body=b"<h1>IPC security</h1><p>Validate the token before dispatch.</p>",
        )

    config = _config(
        tmp_path,
        document_paths=(),
        document_urls=("https://docs.example/security/guide",),
        max_crawl_depth=0,
    )
    session = SecurityIntelligenceSession(
        config,
        code_preparer=_code_preparer,
        document_fetcher=fetcher,
    )
    prepared = session.prepare()
    manifest = json.loads(prepared.document_manifest_path.read_text(encoding="utf-8"))

    assert calls == ["https://docs.example/security/guide"]
    assert manifest["input_urls"] == ["https://docs.example/security/guide"]
    assert manifest["section_count"] == 1
    web_manifest = Path(manifest["web_manifests"][0])
    assert list(web_manifest.parents[1].rglob("snapshots/*.html"))


def test_active_runbook_is_indexed_as_document_knowledge(tmp_path: Path) -> None:
    config = _config(tmp_path)
    store = config.workspace_root / "operational-runbooks" / "runbooks.jsonl"
    registry = RunbookRegistry(
        store,
        policy=RunbookLifecyclePolicy(
            min_occurrences_to_verify=1,
            min_distinct_traces_to_verify=1,
            min_recovery_attempts_to_verify=1,
            min_recovery_success_rate=1.0,
        ),
    )
    fingerprint = FailureFingerprint.create(
        component="sandbox",
        operation="apply_patch",
        message="CreateProcessWithLogonW failed: 1385",
        category="environment",
        error_type="ToolGatewayError",
        retryable=False,
    )
    record = registry.observe_fingerprint(
        fingerprint, source_event_id="e1", trace_id="t1"
    )
    registry.update_draft(
        record.runbook_id,
        title="Windows sandbox error 1385",
        recommended_actions=("Use the controlled exact replacement fallback.",),
        actor="human:test",
        reason="Reviewed fallback.",
    )
    registry.record_recovery(record.runbook_id, success=True, trace_id="t1")
    registry.transition(
        record.runbook_id,
        "active",
        actor="ci:test",
        reason="Smoke passed.",
    )

    session = SecurityIntelligenceSession(config, code_preparer=_code_preparer)
    prepared = session.prepare()
    index = HierarchicalDocumentIndex.read(prepared.document_index_path)
    manifest = json.loads(prepared.document_manifest_path.read_text(encoding="utf-8"))

    assert any(section.source_uri.startswith("runbooks/") for section in index.sections)
    assert manifest["active_runbooks"] == [
        "runbooks/{}.md".format(record.runbook_id)
    ]

def test_config_requires_document_source_and_integer_budgets(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="document path or URL"):
        SecurityIntelligenceConfig(
            repository_root=tmp_path,
            workspace_root=tmp_path / "workspace",
        )
    with pytest.raises(ValueError, match="positive integer"):
        _config(tmp_path, code_tool_budget=1.5)


def test_config_rejects_non_c_cpp_languages(tmp_path: Path) -> None:
    with pytest.raises(ValueError, match="c or cpp"):
        _config(tmp_path, code_languages=("java",))
    with pytest.raises(ValueError, match="c or cpp"):
        _config(tmp_path, code_languages=("c", "python"))


def test_mcp_environment_allowlist_excludes_pythonpath() -> None:
    assert "PYTHONPATH" not in DEFAULT_MCP_ENVIRONMENT_ALLOWLIST

