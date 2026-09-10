from __future__ import annotations

import json
from pathlib import Path

import pytest

from dig_mcp_gateway.analysis_profiles import AnalysisProfile, AnalysisProfileError, ServicePolicy
from dig_mcp_gateway.gateway import ToolDefinition
from dig_mcp_gateway.protocol import tool_result
from dig_mcp_gateway.session import (
    SecurityIntelligenceConfig,
    SecurityIntelligenceSession,
)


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
        return tool_result(name, ok=True, result={"arguments": dict(arguments)})

    def metadata(self, tool_name=None):
        return {"service": self.service, "transport": "fake"}

    def close(self) -> None:
        self.closed = True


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
        self.session_path.write_text("{}\n", encoding="utf-8")
        self.started = True
        return self.session_path

    def metadata(self):
        return {"state": "running" if self.started and not self.closed else "closed"}

    def close(self, *, suppress_errors: bool = False) -> None:
        self.closed = True


def _repository(tmp_path: Path) -> Path:
    repository = tmp_path / "repo"
    repository.mkdir()
    (repository / "main.cpp").write_text("int main() { return 0; }\n", encoding="utf-8")
    return repository


def _document(tmp_path: Path) -> Path:
    path = tmp_path / "security.md"
    path.write_text("# Security\nValidate input.\n", encoding="utf-8")
    return path


def _code_preparer(config, run_id, run_root):
    return "idx_" + "a" * 64, "b" * 40, False


def _document_preparer(config, workspace):
    index = workspace / "documents.json"
    manifest = workspace / "documents-manifest.json"
    index.parent.mkdir(parents=True, exist_ok=True)
    index.write_text('{"schema_version":"1.0","sections":[]}\n', encoding="utf-8")
    manifest.write_text('{"schema_version":"1.0"}\n', encoding="utf-8")
    return index, manifest, False


def _factory(servers):
    def factory(server, config):
        servers.append(server)
        if "security_code_mcp.stdio" in server.args:
            return _Gateway("security-code-mcp", "find_paths")
        return _Gateway("document-knowledge-mcp", "search_documents")

    return factory


def test_small_profile_never_prepares_or_starts_joern(tmp_path: Path) -> None:
    servers = []

    def forbidden_code_preparer(config, run_id, run_root):
        raise AssertionError("Joern preparation must remain disabled")

    session = SecurityIntelligenceSession(
        SecurityIntelligenceConfig(
            repository_root=_repository(tmp_path),
            workspace_root=tmp_path / "workspace",
            document_paths=(_document(tmp_path),),
            run_id="small-profile",
            analysis_profile="small",
            operational_memory_enabled=False,
        ),
        code_preparer=forbidden_code_preparer,
        document_preparer=_document_preparer,
        gateway_factory=_factory(servers),
    )

    with session:
        assert [tool.name for tool in session.list_tools()] == ["search_documents"]

    assert len(servers) == 1
    assert "document_knowledge_mcp.stdio" in servers[0].args


def test_lazy_joern_prepares_early_and_starts_only_on_explicit_activation(
    tmp_path: Path,
) -> None:
    _Worker.instances.clear()
    servers = []
    profile = AnalysisProfile(
        "lazy-code",
        {
            "documents": ServicePolicy("off", "configured"),
            "joern": ServicePolicy("lazy", "run-shared"),
        },
    )
    session = SecurityIntelligenceSession(
        SecurityIntelligenceConfig(
            repository_root=_repository(tmp_path),
            workspace_root=tmp_path / "workspace",
            run_id="lazy-code",
            analysis_profile=profile,
            operational_memory_enabled=False,
        ),
        code_preparer=_code_preparer,
        gateway_factory=_factory(servers),
        joern_worker_factory=_Worker,
    )

    session.prepare()
    assert session.prepared.code_index_id.startswith("idx_")
    assert _Worker.instances == []
    session.start()
    assert session.list_tools() == ()
    assert servers == []

    session.activate_service("joern")
    assert [tool.name for tool in session.list_tools()] == ["find_paths"]
    assert _Worker.instances[0].started
    session.close()
    assert _Worker.instances[0].closed


def test_per_stage_documents_defers_index_and_mcp_until_activation(
    tmp_path: Path,
) -> None:
    calls = []
    servers = []
    profile = AnalysisProfile(
        "documents-per-stage",
        {
            "documents": ServicePolicy("per_stage", "embedded"),
            "joern": ServicePolicy("off", "configured"),
        },
    )

    def document_preparer(config, workspace):
        calls.append("prepared")
        return _document_preparer(config, workspace)

    session = SecurityIntelligenceSession(
        SecurityIntelligenceConfig(
            repository_root=_repository(tmp_path),
            workspace_root=tmp_path / "workspace",
            document_paths=(_document(tmp_path),),
            run_id="documents-per-stage",
            analysis_profile=profile,
            operational_memory_enabled=False,
        ),
        code_preparer=_code_preparer,
        document_preparer=document_preparer,
        gateway_factory=_factory(servers),
    )

    session.start()
    assert calls == []
    assert session.list_tools() == ()
    session.activate_service("documents")
    assert calls == ["prepared"]
    assert [tool.name for tool in session.list_tools()] == ["search_documents"]
    session.close()


def test_all_off_profile_needs_no_documents_and_dry_run_does_not_create_workspace(
    tmp_path: Path,
) -> None:
    profile = AnalysisProfile("all-off", {})
    workspace = tmp_path / "workspace"
    session = SecurityIntelligenceSession(
        SecurityIntelligenceConfig(
            repository_root=_repository(tmp_path),
            workspace_root=workspace,
            run_id="all-off",
            analysis_profile=profile,
            operational_memory_enabled=False,
        )
    )

    plan = session.dry_run()

    assert plan.profile.name == "all-off"
    assert plan.recommendation.suggested_profile == "small"
    assert not workspace.exists()


def test_unknown_code_analyzer_cannot_be_configured(tmp_path: Path) -> None:
    with pytest.raises(AnalysisProfileError, match="unknown analyzer services"):
        AnalysisProfile(
            "future-semgrep",
            {"semgrep": ServicePolicy("lazy", "embedded")},
        )
