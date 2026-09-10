from __future__ import annotations

import builtins
import inspect
from importlib.metadata import PackageNotFoundError, version
import os
import subprocess
import sys
from types import ModuleType

import pytest

import knowledge_mcp.stdio as stdio
from knowledge_mcp.stdio import run_stdio


_MCP_INTEGRATION_AVAILABLE = False
if sys.version_info >= (3, 10):
    try:
        version("mcp")
    except PackageNotFoundError:
        pass
    else:
        import anyio
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client

        _MCP_INTEGRATION_AVAILABLE = True


def test_stdio_reports_clear_optional_dependency_error(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    original_import = builtins.__import__

    def missing_fastmcp(name: str, *args: object, **kwargs: object) -> object:
        if name == "mcp.server.fastmcp":
            raise ModuleNotFoundError("No module named 'mcp.server'")
        return original_import(name, *args, **kwargs)

    monkeypatch.setattr(builtins, "__import__", missing_fastmcp)
    monkeypatch.setattr(stdio.sys, "version_info", (3, 10, 0))
    from knowledge_mcp.service import CapabilityContext, KnowledgeMcpService

    source_root = tmp_path / "agent-visible"
    source_root.mkdir()
    (source_root / "handler.cpp").write_text("void handler() {}\n", encoding="utf-8")
    active_context = CapabilityContext("run", "C0", "agent")
    service = KnowledgeMcpService(
        agent_visible_root=source_root,
        contexts={("run", "C0"): active_context},
    )
    with pytest.raises(RuntimeError, match=r"pip install 'dig\[mcp\]'"):
        run_stdio(service, active_context)


def test_stdio_reports_python310_requirement_before_importing_mcp(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    from knowledge_mcp.service import CapabilityContext, KnowledgeMcpService

    monkeypatch.setattr(stdio.sys, "version_info", (3, 9, 99))
    source_root = tmp_path / "agent-visible"
    source_root.mkdir()
    active_context = CapabilityContext("run", "C0", "agent")
    service = KnowledgeMcpService(
        agent_visible_root=source_root,
        contexts={("run", "C0"): active_context},
    )

    with pytest.raises(RuntimeError, match=r"stdio MCP requires Python >= 3\.10"):
        run_stdio(service, active_context)


def test_stdio_registers_tools_with_external_fastmcp(
    monkeypatch: pytest.MonkeyPatch, tmp_path
) -> None:
    from knowledge_mcp.service import CapabilityContext, KnowledgeMcpService

    class FakeFastMCP:
        instances: list["FakeFastMCP"] = []

        def __init__(self, name: str) -> None:
            self.name = name
            self.registered: dict[str, object] = {}
            self.run_transport: str | None = None
            self.instances.append(self)

        def tool(self):
            def register(callback):
                self.registered[callback.__name__] = callback
                return callback

            return register

        def run(self, *, transport: str) -> None:
            self.run_transport = transport

    external_mcp = ModuleType("mcp")
    external_mcp.__path__ = []  # type: ignore[attr-defined]
    server_module = ModuleType("mcp.server")
    fastmcp_module = ModuleType("mcp.server.fastmcp")
    fastmcp_module.FastMCP = FakeFastMCP  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "mcp", external_mcp)
    monkeypatch.setitem(sys.modules, "mcp.server", server_module)
    monkeypatch.setitem(sys.modules, "mcp.server.fastmcp", fastmcp_module)

    source_root = tmp_path / "agent-visible"
    source_root.mkdir()
    (source_root / "handler.cpp").write_text("void handler() {}\n", encoding="utf-8")
    context = CapabilityContext("run", "C0", "agent")
    service = KnowledgeMcpService(
        agent_visible_root=source_root,
        contexts={("run", "C0"): context},
    )

    monkeypatch.setattr(stdio.sys, "version_info", (3, 10, 0))
    run_stdio(service, context)

    instance = FakeFastMCP.instances[-1]
    assert instance.name == "dig-knowledge-mcp"
    assert instance.run_transport == "stdio"
    assert set(instance.registered) == set(service.tool_names)
    source_parameters = inspect.signature(instance.registered["read_source_file"]).parameters
    assert "path" in source_parameters
    assert "arguments" not in source_parameters
    source = instance.registered["read_source_file"](path="handler.cpp")
    assert source["result"]["content"] == "void handler() {}\n"
    denied = instance.registered["ingest_wiki"](seed_url="https://example.test")
    assert denied["error"]["code"] == "policy_denied"


def test_cli_parses_config_and_builds_registered_service_without_fastmcp(tmp_path) -> None:
    from code_knowledge.legacy import CodeGraph, CodeGraphStore
    from code_knowledge.source_access import repository_identity, source_snapshot_hash
    from knowledge_mcp.stdio import (
        build_service,
        parse_cli_args,
        resolve_active_context,
    )

    source_root = tmp_path / "agent-visible"
    source_root.mkdir()
    (source_root / "handler.cpp").write_text("void handler() {}\n", encoding="utf-8")
    subprocess.run(["git", "init"], cwd=source_root, check=True, capture_output=True, text=True)
    subprocess.run(["git", "add", "handler.cpp"], cwd=source_root, check=True, capture_output=True, text=True)
    subprocess.run(
        [
            "git",
            "-c",
            "user.name=test",
            "-c",
            "user.email=test@example.invalid",
            "commit",
            "-m",
            "fixture",
        ],
        cwd=source_root,
        check=True,
        capture_output=True,
        text=True,
    )
    commit = subprocess.run(
        ["git", "rev-parse", "HEAD"],
        cwd=source_root,
        check=True,
        capture_output=True,
        text=True,
    ).stdout.strip()
    knowledge_root = tmp_path / "knowledge"
    graph_root = tmp_path / "code-graph"
    CodeGraphStore(graph_root).write(
        CodeGraph(
            repository=source_root.name,
            source_commit=commit,
            provider="fixture",
            provider_version="1",
            entities=(),
            edges=(),
            repository_identity=repository_identity(source_root),
            source_snapshot_hash=source_snapshot_hash(source_root),
        )
    )

    arguments = parse_cli_args(
        [
            "--agent-visible-root",
            str(source_root),
            "--knowledge-root",
            str(knowledge_root),
            "--code-graph-path",
            str(graph_root / "code_graph.json"),
            "--context",
            "controller-run:controller:controller",
            "--context",
            "agent-run:C1:agent:3",
            "--active-context",
            "agent-run:C1",
        ]
    )
    service = build_service(arguments)

    assert service.agent_visible_root == source_root.resolve()
    assert service.code_graph.source_commit == commit
    assert service.canonical_store.root == knowledge_root
    controller = service._contexts[("controller-run", "controller")]
    assert controller.capability == "controller"
    assert service._contexts[("agent-run", "C1")].tool_budget == 3
    assert service.call_tool("get_ingestion_status", {}, controller)["result"] == {"jobs": {}}
    assert resolve_active_context(arguments, service) == service._contexts[("agent-run", "C1")]


def test_cli_requires_registered_active_context(tmp_path) -> None:
    from knowledge_mcp.stdio import parse_cli_args

    source_root = tmp_path / "agent-visible"
    source_root.mkdir()
    with pytest.raises(SystemExit):
        parse_cli_args(
            [
                "--agent-visible-root",
                str(source_root),
                "--context",
                "run:C0:agent",
            ]
        )


def test_cli_rejects_active_context_missing_from_registered_contexts(tmp_path) -> None:
    from knowledge_mcp.stdio import (
        build_service,
        parse_cli_args,
        resolve_active_context,
    )

    source_root = tmp_path / "agent-visible"
    source_root.mkdir()
    arguments = parse_cli_args(
        [
            "--agent-visible-root",
            str(source_root),
            "--context",
            "run:C0:agent",
            "--active-context",
            "other-run:C0",
        ]
    )

    with pytest.raises(ValueError, match="active context is not registered"):
        resolve_active_context(arguments, build_service(arguments))


@pytest.mark.skipif(
    not _MCP_INTEGRATION_AVAILABLE,
    reason="real MCP stdio integration requires Python >= 3.10 and the mcp dev dependency",
)
def test_real_stdio_server_binds_context_and_returns_service_envelope(tmp_path) -> None:
    source_root = tmp_path / "agent-visible"
    source_root.mkdir()
    (source_root / "handler.cpp").write_bytes(b"int main() { return 0; }\n")

    async def exercise_stdio_server() -> None:
        parameters = StdioServerParameters(
            command=sys.executable,
            args=[
                "-m",
                "knowledge_mcp.stdio",
                "--agent-visible-root",
                str(source_root),
                "--context",
                "stdio-run:C0:agent",
                "--active-context",
                "stdio-run:C0",
                "--enable-legacy-cards",
            ],
            env=dict(os.environ),
        )
        with anyio.fail_after(15):
            async with stdio_client(parameters) as (reader, writer):
                async with ClientSession(reader, writer) as session:
                    await session.initialize()
                    tools = await session.list_tools()
                    source_tool = next(tool for tool in tools.tools if tool.name == "read_source_file")
                    assert "context" not in source_tool.inputSchema.get("properties", {})
                    assert "path" in source_tool.inputSchema.get("properties", {})

                    response = await session.call_tool(
                        "read_source_file",
                        {
                            "path": "handler.cpp",
                            "request_id": "stdio-request",
                        },
                    )

        assert response.isError is False
        assert response.structuredContent is not None
        assert response.structuredContent["request_id"] == "stdio-request"
        assert response.structuredContent["schema_version"] == "1.0"
        assert response.structuredContent["snapshot_hash"]
        assert response.structuredContent["result"]["content"] == "int main() { return 0; }\n"

    anyio.run(exercise_stdio_server)
