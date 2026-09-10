"""Transport-neutral tool gateways for the security agent.

The runner depends on this small synchronous boundary.  A gateway may wrap an
in-process service, one or more gateways, or a real MCP client session.
"""

from __future__ import annotations

import asyncio
import copy
import json
import os
import sys
import threading
from contextlib import AsyncExitStack
from dataclasses import dataclass, field
from datetime import timedelta
from pathlib import Path
from typing import Any, Iterable, Mapping, Protocol, Sequence, TextIO, runtime_checkable

from .protocol import TOOL_PROTOCOL_VERSION, protocol_error, tool_result


class ToolGatewayError(RuntimeError):
    """A gateway lifecycle, discovery, transport, or response error."""


@dataclass(frozen=True)
class ToolDefinition:
    """A transport-neutral MCP tool descriptor."""

    name: str
    description: str = ""
    input_schema: Mapping[str, Any] = field(
        default_factory=lambda: {"type": "object", "properties": {}}
    )
    output_schema: Mapping[str, Any] | None = None

    def __post_init__(self) -> None:
        if not isinstance(self.name, str) or not self.name.strip():
            raise ValueError("tool definition requires a non-empty name")
        if not isinstance(self.input_schema, Mapping):
            raise ValueError("tool input_schema must be an object")
        if self.output_schema is not None and not isinstance(
            self.output_schema, Mapping
        ):
            raise ValueError("tool output_schema must be an object or None")
        object.__setattr__(self, "name", self.name.strip())
        object.__setattr__(self, "description", str(self.description or ""))
        object.__setattr__(self, "input_schema", copy.deepcopy(dict(self.input_schema)))
        if self.output_schema is not None:
            object.__setattr__(
                self, "output_schema", copy.deepcopy(dict(self.output_schema))
            )

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "ToolDefinition":
        input_schema = value.get(
            "input_schema",
            value.get("inputSchema", value.get("parameters", {})),
        )
        output_schema = value.get("output_schema", value.get("outputSchema"))
        return cls(
            name=str(value.get("name", "")),
            description=str(value.get("description", "") or ""),
            input_schema=input_schema if isinstance(input_schema, Mapping) else {},
            output_schema=(
                output_schema if isinstance(output_schema, Mapping) else None
            ),
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "name": self.name,
            "description": self.description,
            "input_schema": copy.deepcopy(dict(self.input_schema)),
            "output_schema": (
                copy.deepcopy(dict(self.output_schema))
                if self.output_schema is not None
                else None
            ),
        }


def coerce_tool_definitions(
    values: Iterable[ToolDefinition | Mapping[str, Any]],
) -> tuple[ToolDefinition, ...]:
    definitions = tuple(
        value if isinstance(value, ToolDefinition) else ToolDefinition.from_mapping(value)
        for value in values
    )
    names = [definition.name for definition in definitions]
    if len(names) != len(set(names)):
        raise ValueError("tool definitions contain duplicate names")
    return definitions


@runtime_checkable
class ToolGateway(Protocol):
    """Synchronous tool boundary consumed by ``SecurityAgentRunner``."""

    @property
    def gateway_name(self) -> str:
        """Stable implementation/server label used in audit metadata."""

    def list_tools(self) -> tuple[ToolDefinition, ...]:
        """Return the tools discovered from this gateway."""

    def call_tool(
        self, name: str, arguments: Mapping[str, Any]
    ) -> Mapping[str, Any]:
        """Call one tool and return the normalized DIG response envelope."""

    def metadata(self, tool_name: str | None = None) -> Mapping[str, Any]:
        """Return non-secret transport metadata for auditing."""

    def close(self) -> None:
        """Release owned resources.  It is safe to call more than once."""


def _permissive_definition(name: str) -> ToolDefinition:
    return ToolDefinition(
        name=name,
        description="Tool exposed by an in-process service.",
        input_schema={
            "type": "object",
            "properties": {},
            "additionalProperties": True,
        },
    )


def _normalize_response(name: str, payload: Any, *, is_error: bool = False) -> dict[str, Any]:
    if isinstance(payload, Mapping):
        value = dict(payload)
        if set(value) == {"result"} and isinstance(value["result"], Mapping):
            value = dict(value["result"])
        if "ok" in value:
            value.setdefault("protocol_version", TOOL_PROTOCOL_VERSION)
            return value
        if is_error:
            return tool_result(
                name,
                ok=False,
                error=protocol_error("mcp_tool_error", str(value)[:1000]),
            )
        return tool_result(name, ok=True, result=value)
    if is_error:
        return tool_result(
            name,
            ok=False,
            error=protocol_error("mcp_tool_error", str(payload)[:1000]),
        )
    return tool_result(name, ok=True, result=payload)


class LocalServiceToolGateway:
    """Compatibility adapter for an existing in-process ``call_tool`` service."""

    def __init__(
        self,
        service: Any,
        context: Any = None,
        *,
        tool_definitions: Iterable[ToolDefinition | Mapping[str, Any]] | None = None,
        name: str | None = None,
    ) -> None:
        call_tool = getattr(service, "call_tool", None)
        if not callable(call_tool):
            raise ValueError("local service must expose call_tool(name, arguments, context)")
        service_names = tuple(str(value) for value in getattr(service, "tool_names", ()))
        declared_definitions = getattr(service, "tool_definitions", None)
        if tool_definitions is not None:
            definitions = coerce_tool_definitions(tool_definitions)
        elif declared_definitions is not None:
            definitions = coerce_tool_definitions(declared_definitions)
        else:
            definitions = tuple(
                _permissive_definition(value) for value in service_names
            )
        if not definitions:
            raise ValueError("local service gateway requires at least one tool")
        if service_names and set(service_names) != {
            definition.name for definition in definitions
        }:
            raise ValueError("local tool definitions do not match service.tool_names")
        self.service = service
        self.context = context
        self._definitions = definitions
        self._tool_names = frozenset(definition.name for definition in definitions)
        self._name = name or type(service).__name__

    @property
    def gateway_name(self) -> str:
        return self._name

    def list_tools(self) -> tuple[ToolDefinition, ...]:
        return self._definitions

    def call_tool(self, name: str, arguments: Mapping[str, Any]) -> Mapping[str, Any]:
        if name not in self._tool_names:
            raise ToolGatewayError("tool is not exposed by this gateway: {}".format(name))
        if not isinstance(arguments, Mapping):
            raise ToolGatewayError("tool arguments must be an object")
        response = self.service.call_tool(name, dict(arguments), self.context)
        return _normalize_response(name, response)

    def metadata(self, tool_name: str | None = None) -> Mapping[str, Any]:
        value: dict[str, Any] = {
            "service": self.gateway_name,
            "gateway": self.gateway_name,
            "transport": "local",
        }
        for attribute in ("run_id", "index_id"):
            item = getattr(self.context, attribute, None)
            if isinstance(item, str) and item:
                value[attribute] = item
        return value

    def close(self) -> None:
        return None


class CompositeToolGateway:
    """Merge distinct tools from multiple gateways into one discovery surface."""

    def __init__(
        self,
        gateways: Mapping[str, ToolGateway] | Sequence[ToolGateway],
        *,
        close_children: bool = False,
    ) -> None:
        if isinstance(gateways, Mapping):
            items = tuple((str(name), gateway) for name, gateway in gateways.items())
        else:
            items = tuple((gateway.gateway_name, gateway) for gateway in gateways)
        if not items:
            raise ValueError("composite gateway requires at least one child")
        routes: dict[str, ToolGateway] = {}
        definitions: list[ToolDefinition] = []
        for _, gateway in items:
            for definition in gateway.list_tools():
                if definition.name in routes:
                    raise ValueError(
                        "duplicate tool across gateways: {}".format(definition.name)
                    )
                routes[definition.name] = gateway
                definitions.append(definition)
        self._items = items
        self._routes = routes
        self._definitions = tuple(sorted(definitions, key=lambda value: value.name))
        self._close_children = close_children

    @property
    def gateway_name(self) -> str:
        return "composite-mcp"

    def list_tools(self) -> tuple[ToolDefinition, ...]:
        return self._definitions

    def call_tool(self, name: str, arguments: Mapping[str, Any]) -> Mapping[str, Any]:
        gateway = self._routes.get(name)
        if gateway is None:
            raise ToolGatewayError("tool is not exposed by this gateway: {}".format(name))
        return gateway.call_tool(name, arguments)

    def metadata(self, tool_name: str | None = None) -> Mapping[str, Any]:
        if tool_name is not None and tool_name in self._routes:
            child = dict(self._routes[tool_name].metadata(tool_name))
            child["parent_gateway"] = self.gateway_name
            return child
        return {
            "service": self.gateway_name,
            "gateway": self.gateway_name,
            "transport": "composite",
            "children": {
                name: dict(gateway.metadata()) for name, gateway in self._items
            },
        }

    def close(self) -> None:
        if not self._close_children:
            return
        for _, gateway in reversed(self._items):
            gateway.close()


class DynamicCompositeToolGateway:
    """A composite whose explicitly activated services may be added at runtime."""

    def __init__(self, *, close_children: bool = False) -> None:
        self._lock = threading.RLock()
        self._items: dict[str, ToolGateway] = {}
        self._routes: dict[str, ToolGateway] = {}
        self._definitions: dict[str, ToolDefinition] = {}
        self._close_children = close_children
        self._closed = False

    @property
    def gateway_name(self) -> str:
        return "dynamic-composite-mcp"

    @property
    def service_names(self) -> tuple[str, ...]:
        with self._lock:
            return tuple(self._items)

    def add_gateway(self, name: str, gateway: ToolGateway) -> None:
        service = str(name).strip()
        if not service:
            raise ValueError("dynamic composite service name is required")
        definitions = tuple(gateway.list_tools())
        if not definitions:
            raise ValueError("dynamic composite child exposes no tools")
        with self._lock:
            if self._closed:
                raise ToolGatewayError("dynamic composite gateway is closed")
            if service in self._items:
                raise ValueError("duplicate dynamic composite service: {}".format(service))
            duplicates = sorted(
                definition.name
                for definition in definitions
                if definition.name in self._routes
            )
            if duplicates:
                raise ValueError(
                    "duplicate tool across gateways: {}".format(", ".join(duplicates))
                )
            self._items[service] = gateway
            for definition in definitions:
                self._routes[definition.name] = gateway
                self._definitions[definition.name] = definition

    def list_tools(self) -> tuple[ToolDefinition, ...]:
        with self._lock:
            return tuple(
                self._definitions[name] for name in sorted(self._definitions)
            )

    def call_tool(self, name: str, arguments: Mapping[str, Any]) -> Mapping[str, Any]:
        with self._lock:
            gateway = self._routes.get(name)
        if gateway is None:
            raise ToolGatewayError("tool is not exposed by this gateway: {}".format(name))
        return gateway.call_tool(name, arguments)

    def metadata(self, tool_name: str | None = None) -> Mapping[str, Any]:
        with self._lock:
            routed = None if tool_name is None else self._routes.get(tool_name)
            items = tuple(self._items.items())
        if routed is not None:
            child = dict(routed.metadata(tool_name))
            child["parent_gateway"] = self.gateway_name
            return child
        return {
            "service": self.gateway_name,
            "gateway": self.gateway_name,
            "transport": "dynamic-composite",
            "children": {name: dict(gateway.metadata()) for name, gateway in items},
        }

    def close(self) -> None:
        with self._lock:
            if self._closed:
                return
            self._closed = True
            items = tuple(self._items.items())
            self._items.clear()
            self._routes.clear()
            self._definitions.clear()
        if self._close_children:
            error: Exception | None = None
            for _, gateway in reversed(items):
                try:
                    gateway.close()
                except Exception as exc:
                    if error is None:
                        error = exc
            if error is not None:
                raise ToolGatewayError(
                    "failed to close dynamic composite child: {}".format(error)
                ) from error


@dataclass(frozen=True)
class StdioMcpServer:
    command: str
    args: tuple[str, ...] = ()
    env: Mapping[str, str] | None = field(default=None, repr=False)
    inherit_env: bool = True
    cwd: str | Path | None = None
    encoding: str = "utf-8"

    def __post_init__(self) -> None:
        if not isinstance(self.command, str) or not self.command.strip():
            raise ValueError("stdio MCP server requires a command")
        object.__setattr__(self, "args", tuple(str(value) for value in self.args))
        if type(self.inherit_env) is not bool:
            raise ValueError("inherit_env must be a boolean")
        if self.env is not None:
            object.__setattr__(
                self,
                "env",
                {str(key): str(value) for key, value in self.env.items()},
            )


class StdioMcpToolGateway:
    """Persistent synchronous gateway backed by a real MCP stdio client session."""

    def __init__(
        self,
        server: StdioMcpServer,
        *,
        request_timeout_seconds: float = 60.0,
        startup_timeout_seconds: float = 30.0,
        errlog: TextIO | None = None,
    ) -> None:
        if request_timeout_seconds <= 0 or startup_timeout_seconds <= 0:
            raise ValueError("MCP timeouts must be positive")
        try:
            import mcp  # noqa: F401
        except ImportError as exc:
            raise RuntimeError(
                "stdio MCP gateway requires the optional dependency: pip install 'dig[mcp]'"
            ) from exc
        self.server = server
        self.request_timeout_seconds = request_timeout_seconds
        self.startup_timeout_seconds = startup_timeout_seconds
        self.errlog = errlog or sys.stderr
        self._loop: asyncio.AbstractEventLoop | None = None
        self._stack: AsyncExitStack | None = None
        self._session: Any = None
        self._main_task: asyncio.Task[Any] | None = None
        self._stop_event: asyncio.Event | None = None
        self._definitions: tuple[ToolDefinition, ...] = ()
        self._server_name = "stdio-mcp"
        self._server_version = ""
        self._startup_error: BaseException | None = None
        self._ready = threading.Event()
        self._closed = threading.Event()
        self._thread = threading.Thread(
            target=self._thread_main,
            name="dig-stdio-mcp-client",
            daemon=True,
        )
        self._thread.start()
        if not self._ready.wait(self.startup_timeout_seconds):
            self.close()
            raise ToolGatewayError("timed out starting MCP stdio server")
        if self._startup_error is not None:
            raise ToolGatewayError(
                "failed to start MCP stdio server: {}".format(self._startup_error)
            ) from self._startup_error
        if not self._definitions:
            self.close()
            raise ToolGatewayError("MCP server exposed no tools")

    @property
    def gateway_name(self) -> str:
        return self._server_name

    def _thread_main(self) -> None:
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        self._loop = loop
        try:
            self._main_task = loop.create_task(self._session_main())
            loop.run_until_complete(self._main_task)
        except BaseException as exc:
            self._startup_error = exc
            self._ready.set()
        finally:
            pending = asyncio.all_tasks(loop)
            for task in pending:
                task.cancel()
            if pending:
                loop.run_until_complete(asyncio.gather(*pending, return_exceptions=True))
            loop.close()
            self._closed.set()

    async def _session_main(self) -> None:
        from mcp import ClientSession, StdioServerParameters
        from mcp.client.stdio import stdio_client

        parameters = StdioServerParameters(
            command=self.server.command,
            args=list(self.server.args),
            env=(
                (
                    {**os.environ, **dict(self.server.env)}
                    if self.server.inherit_env
                    else dict(self.server.env)
                )
                if self.server.env is not None
                else (None if self.server.inherit_env else {})
            ),
            cwd=self.server.cwd,
            encoding=self.server.encoding,
        )
        async with AsyncExitStack() as stack:
            self._stack = stack
            read_stream, write_stream = await stack.enter_async_context(
                stdio_client(parameters, errlog=self.errlog)
            )
            self._session = await stack.enter_async_context(
                ClientSession(
                    read_stream,
                    write_stream,
                    read_timeout_seconds=timedelta(
                        seconds=self.request_timeout_seconds
                    ),
                )
            )
            initialized = await self._session.initialize()
            server_info = getattr(initialized, "serverInfo", None)
            self._server_name = str(getattr(server_info, "name", "stdio-mcp"))
            self._server_version = str(getattr(server_info, "version", ""))
            self._definitions = await self._discover_tools()
            self._stop_event = asyncio.Event()
            self._ready.set()
            await self._stop_event.wait()

    async def _discover_tools(self) -> tuple[ToolDefinition, ...]:
        definitions: list[ToolDefinition] = []
        cursor: str | None = None
        while True:
            result = await self._session.list_tools(cursor=cursor)
            for tool in result.tools:
                definitions.append(
                    ToolDefinition(
                        name=tool.name,
                        description=tool.description or "",
                        input_schema=tool.inputSchema,
                        output_schema=tool.outputSchema,
                    )
                )
            cursor = getattr(result, "nextCursor", None)
            if not cursor:
                break
        return coerce_tool_definitions(definitions)

    def _submit(self, coroutine: Any) -> Any:
        if self._closed.is_set() or self._loop is None or not self._thread.is_alive():
            if hasattr(coroutine, "close"):
                coroutine.close()
            raise ToolGatewayError("MCP stdio gateway is closed")
        future = asyncio.run_coroutine_threadsafe(coroutine, self._loop)
        try:
            return future.result(timeout=self.request_timeout_seconds)
        except TimeoutError as exc:
            future.cancel()
            raise ToolGatewayError("MCP tool request timed out") from exc
        except Exception as exc:
            raise ToolGatewayError("MCP client request failed: {}".format(exc)) from exc

    def list_tools(self) -> tuple[ToolDefinition, ...]:
        return self._definitions

    def refresh_tools(self) -> tuple[ToolDefinition, ...]:
        self._definitions = self._submit(self._discover_tools())
        return self._definitions

    async def _call_tool_async(self, name: str, arguments: Mapping[str, Any]) -> Any:
        return await self._session.call_tool(name, dict(arguments))

    @staticmethod
    def _content_payload(result: Any) -> Any:
        structured = getattr(result, "structuredContent", None)
        if structured is not None:
            return structured
        content = getattr(result, "content", ())
        values: list[Any] = []
        for item in content:
            text = getattr(item, "text", None)
            if isinstance(text, str):
                try:
                    values.append(json.loads(text))
                except json.JSONDecodeError:
                    values.append(text)
                continue
            dump = getattr(item, "model_dump", None)
            values.append(dump(mode="json") if callable(dump) else repr(item))
        return values[0] if len(values) == 1 else values

    def call_tool(self, name: str, arguments: Mapping[str, Any]) -> Mapping[str, Any]:
        if name not in {definition.name for definition in self._definitions}:
            raise ToolGatewayError("tool is not exposed by this gateway: {}".format(name))
        if not isinstance(arguments, Mapping):
            raise ToolGatewayError("tool arguments must be an object")
        result = self._submit(self._call_tool_async(name, arguments))
        return _normalize_response(
            name,
            self._content_payload(result),
            is_error=bool(getattr(result, "isError", False)),
        )

    def metadata(self, tool_name: str | None = None) -> Mapping[str, Any]:
        value = {
            "service": self.gateway_name,
            "gateway": self.gateway_name,
            "transport": "stdio",
        }
        if self._server_version:
            value["server_version"] = self._server_version
        return value

    def close(self) -> None:
        if self._closed.is_set():
            return
        loop = self._loop
        if loop is not None and self._thread.is_alive():
            if self._stop_event is not None:
                loop.call_soon_threadsafe(self._stop_event.set)
            elif self._main_task is not None:
                loop.call_soon_threadsafe(self._main_task.cancel)
            self._thread.join(timeout=self.startup_timeout_seconds)
        self._closed.set()

    def __enter__(self) -> "StdioMcpToolGateway":
        return self

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        self.close()
