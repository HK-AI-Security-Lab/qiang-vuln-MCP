"""One-shot preparation and lifecycle management for both DIG MCP services."""

from __future__ import annotations

import json
import os
import subprocess
import sys
from dataclasses import dataclass, field, replace
from datetime import datetime, timezone
from hashlib import sha256
from pathlib import Path
from typing import Any, Callable, Mapping
from uuid import uuid4

from .analysis_profiles import (
    AVAILABLE_SERVICES,
    AnalysisExecutionPlan,
    AnalysisProfile,
    build_execution_plan,
    coerce_analysis_profile,
)
from .evidence import EvidenceReference, EvidenceRegistry
from .gateway import (
    DynamicCompositeToolGateway,
    StdioMcpServer,
    StdioMcpToolGateway,
    ToolDefinition,
    ToolGateway,
)
from .docker_runtime import resolve_docker_context
from .joern_worker import JoernWorkerLease
from .recovery import RecoveryAwareToolGateway
from .version import TOOL_PROTOCOL_VERSION


SESSION_SCHEMA_VERSION = "1.0"
SUPPORTED_CODE_LANGUAGES = frozenset({"c", "cpp"})
DEFAULT_MCP_ENVIRONMENT_ALLOWLIST = (
    "APPDATA",
    "COMSPEC",
    "CONDA_DEFAULT_ENV",
    "CONDA_PREFIX",
    "DOCKER_CERT_PATH",
    "DOCKER_CONFIG",
    "DOCKER_CONTEXT",
    "DOCKER_HOST",
    "DOCKER_TLS_VERIFY",
    "HOME",
    "LANG",
    "LANGUAGE",
    "LC_ALL",
    "LOCALAPPDATA",
    "PATH",
    "PATHEXT",
    "PYTHONIOENCODING",
    "PYTHONUTF8",
    "REQUESTS_CA_BUNDLE",
    "SSL_CERT_DIR",
    "SSL_CERT_FILE",
    "SYSTEMROOT",
    "TEMP",
    "TMP",
    "TMPDIR",
    "USERPROFILE",
    "VIRTUAL_ENV",
    "WINDIR",
)


class SessionLifecycleError(RuntimeError):
    """Base error for preparation, startup, use, or shutdown failures."""


class SessionDependencyError(SessionLifecycleError):
    """A required release unit is not installed."""


class SessionPreparationError(SessionLifecycleError):
    """Code or document index preparation failed."""


class SessionStateError(SessionLifecycleError):
    """An operation is invalid for the current lifecycle state."""


def _positive(value: int | float, name: str) -> None:
    if isinstance(value, bool) or not isinstance(value, (int, float)) or value <= 0:
        raise ValueError("{} must be positive".format(name))


@dataclass(frozen=True)
class SecurityIntelligenceConfig:
    """Inputs a Harness owns; internal index IDs and subprocesses are hidden."""

    repository_root: Path
    workspace_root: Path
    document_paths: tuple[Path, ...] = ()
    document_urls: tuple[str, ...] = ()
    document_config_path: Path | None = None
    expected_commit: str = ""
    run_id: str = ""
    python_executable: str = sys.executable
    code_artifact_root: Path | None = None
    code_include_paths: tuple[str, ...] = ()
    code_exclude_paths: tuple[str, ...] = ()
    code_languages: tuple[str, ...] = ("c", "cpp")
    max_source_files: int = 50_000
    max_source_bytes: int = 2_000_000_000
    code_tool_budget: int = 12
    document_tool_budget: int = 8
    max_crawl_depth: int = 2
    max_crawl_pages: int = 100
    max_response_bytes: int = 1_000_000
    fetch_timeout_seconds: float = 10.0
    robots_policy: str = "allow_all"
    refresh_documents: bool = False
    force_code_reindex: bool = False
    request_timeout_seconds: float = 60.0
    startup_timeout_seconds: float = 30.0
    analysis_profile: AnalysisProfile | Mapping[str, Any] | str = "full"
    code_query_runtime: str = "shared"
    docker_context: str = "auto"
    joern_worker_startup_timeout_seconds: float = 240.0
    operational_memory_enabled: bool = True
    runbook_store_path: Path | None = None
    max_retryable_identical_failures: int = 2
    mcp_environment_allowlist: tuple[str, ...] = DEFAULT_MCP_ENVIRONMENT_ALLOWLIST
    mcp_environment_overrides: Mapping[str, str] = field(
        default_factory=dict,
        repr=False,
    )

    def __post_init__(self) -> None:
        object.__setattr__(self, "repository_root", Path(self.repository_root))
        object.__setattr__(self, "workspace_root", Path(self.workspace_root))
        object.__setattr__(
            self, "document_paths", tuple(Path(value) for value in self.document_paths)
        )
        object.__setattr__(
            self, "document_urls", tuple(str(value).strip() for value in self.document_urls)
        )
        if self.document_config_path is not None:
            object.__setattr__(self, "document_config_path", Path(self.document_config_path))
        if self.code_artifact_root is not None:
            object.__setattr__(self, "code_artifact_root", Path(self.code_artifact_root))
        if self.runbook_store_path is not None:
            object.__setattr__(self, "runbook_store_path", Path(self.runbook_store_path))
        allowlist = tuple(
            str(name).strip() for name in self.mcp_environment_allowlist
        )
        overrides = {
            str(name).strip(): str(value)
            for name, value in self.mcp_environment_overrides.items()
        }
        if any(not name or "=" in name or "\0" in name for name in (*allowlist, *overrides)):
            raise ValueError("MCP environment variable names must be non-empty names")
        object.__setattr__(self, "mcp_environment_allowlist", allowlist)
        object.__setattr__(self, "mcp_environment_overrides", overrides)
        profile = coerce_analysis_profile(self.analysis_profile)
        object.__setattr__(self, "analysis_profile", profile)
        documents = profile.service("documents")
        if (
            documents.can_activate_locally
            and not self.document_paths
            and not self.document_urls
            and self.document_config_path is None
        ):
            raise ValueError("at least one document path or URL is required")
        if not self.python_executable.strip():
            raise ValueError("python_executable is required")
        if self.code_query_runtime not in {"shared", "disposable"}:
            raise ValueError("code_query_runtime must be shared or disposable")
        languages = tuple(str(value).strip().lower() for value in self.code_languages)
        if not languages or any(value not in SUPPORTED_CODE_LANGUAGES for value in languages):
            raise ValueError("code_languages must contain only c or cpp")
        if len(languages) != len(set(languages)):
            raise ValueError("code_languages contains duplicate values")
        object.__setattr__(self, "code_languages", languages)
        object.__setattr__(self, "docker_context", resolve_docker_context(self.docker_context))
        if self.run_id and (
            len(self.run_id) > 96 or any(value in self.run_id for value in ("/", "\\", "\0"))
        ):
            raise ValueError("run_id must be bounded text without path separators")
        for name in (
            "max_source_files",
            "max_source_bytes",
            "code_tool_budget",
            "document_tool_budget",
            "max_crawl_pages",
            "max_response_bytes",
            "max_retryable_identical_failures",
        ):
            value = getattr(self, name)
            if type(value) is not int or value < 1:
                raise ValueError("{} must be a positive integer".format(name))
        for name in (
            "fetch_timeout_seconds",
            "request_timeout_seconds",
            "startup_timeout_seconds",
            "joern_worker_startup_timeout_seconds",
        ):
            _positive(getattr(self, name), name)
        if not isinstance(self.max_crawl_depth, int) or self.max_crawl_depth < 0:
            raise ValueError("max_crawl_depth must be a non-negative integer")
        if self.robots_policy not in {"allow_all", "require_allow", "deny_all"}:
            raise ValueError("robots_policy must be allow_all, require_allow, or deny_all")


@dataclass(frozen=True)
class PreparedSecurityIntelligence:
    run_id: str
    source_commit: str
    code_index_id: str
    code_artifact_root: Path
    document_index_path: Path
    document_manifest_path: Path
    run_root: Path
    session_manifest_path: Path
    runbook_store_path: Path
    reused_code_index: bool
    reused_document_index: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "run_id": self.run_id,
            "source_commit": self.source_commit,
            "code_index_id": self.code_index_id,
            "code_artifact_root": str(self.code_artifact_root),
            "document_index_path": str(self.document_index_path),
            "document_manifest_path": str(self.document_manifest_path),
            "run_root": str(self.run_root),
            "session_manifest_path": str(self.session_manifest_path),
            "runbook_store_path": str(self.runbook_store_path),
            "reused_code_index": self.reused_code_index,
            "reused_document_index": self.reused_document_index,
        }


CodePreparer = Callable[[SecurityIntelligenceConfig, str, Path], tuple[str, str, bool]]
DocumentPreparer = Callable[
    [SecurityIntelligenceConfig, Path], tuple[Path, Path, bool]
]
GatewayFactory = Callable[[StdioMcpServer, SecurityIntelligenceConfig], ToolGateway]
JoernWorkerFactory = Callable[..., Any]


def _utc_now() -> str:
    return datetime.now(timezone.utc).isoformat()


def _stable_hash(value: Any) -> str:
    return sha256(
        json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )
    ).hexdigest()


def _write_json(path: Path, value: Mapping[str, Any]) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_suffix(path.suffix + ".tmp")
    temporary.write_text(
        json.dumps(value, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
        encoding="utf-8",
    )
    temporary.replace(path)


def _git(repository: Path, *arguments: str) -> str:
    completed = subprocess.run(
        ("git", *arguments),
        cwd=repository,
        check=False,
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
        timeout=30,
    )
    if completed.returncode != 0:
        raise SessionPreparationError(
            "git {} failed: {}".format(" ".join(arguments), completed.stderr.strip()[:1000])
        )
    return completed.stdout.strip()


class SecurityIntelligenceSession:
    """Prepare both indexes and expose one persistent composite ToolGateway."""

    def __init__(
        self,
        config: SecurityIntelligenceConfig,
        *,
        code_preparer: CodePreparer | None = None,
        document_preparer: DocumentPreparer | None = None,
        gateway_factory: GatewayFactory | None = None,
        joern_worker_factory: JoernWorkerFactory | None = None,
        document_fetcher: Any = None,
    ) -> None:
        self.config = config
        self.run_id = config.run_id or "dig-{}".format(uuid4().hex[:16])
        self._code_preparer = code_preparer or self._prepare_code_index
        self._document_preparer = document_preparer or self._prepare_document_index
        self._gateway_factory = gateway_factory or self._stdio_gateway
        self._joern_worker_factory = joern_worker_factory or JoernWorkerLease
        self._document_fetcher = document_fetcher
        self._gateway: ToolGateway | None = None
        self._dynamic_gateway: DynamicCompositeToolGateway | None = None
        self._joern_worker: Any = None
        self._service_states: dict[str, str] = {
            service: self.config.analysis_profile.service(service).activation
            for service in AVAILABLE_SERVICES
        }
        self._evidence_registry: EvidenceRegistry | None = None
        self._last_evidence_references: tuple[EvidenceReference, ...] = ()
        self._prepared: PreparedSecurityIntelligence | None = None
        self._runbook_registry: Any = None
        self._runbook_ingest_summary: dict[str, Any] = {}
        self._state = "new"
        self._failure = ""

    @property
    def state(self) -> str:
        return self._state

    @property
    def prepared(self) -> PreparedSecurityIntelligence:
        if self._prepared is None:
            raise SessionStateError("session indexes have not been prepared")
        return self._prepared

    @property
    def gateway_name(self) -> str:
        return "dig-security-intelligence-session"

    def _manifest_value(self) -> dict[str, Any]:
        return {
            "schema_version": SESSION_SCHEMA_VERSION,
            "tool_protocol_version": TOOL_PROTOCOL_VERSION,
            "status": self._state,
            "run_id": self.run_id,
            "failure": self._failure,
            "prepared": None if self._prepared is None else self._prepared.to_dict(),
            "budgets": {
                "code_tools": self.config.code_tool_budget,
                "document_tools": self.config.document_tool_budget,
            },
            "analysis_profile": self.config.analysis_profile.to_dict(),
            "service_states": dict(sorted(self._service_states.items())),
            "active_services": (
                [] if self._dynamic_gateway is None
                else list(self._dynamic_gateway.service_names)
            ),
            "code_runtime": {
                "mode": self.config.code_query_runtime,
                "worker": (
                    None
                    if self._joern_worker is None
                    else dict(self._joern_worker.metadata())
                ),
            },
            "evidence_registry": {
                "path": "" if self._evidence_registry is None else str(self._evidence_registry.path),
                "evidence_count": 0 if self._evidence_registry is None else len(self._evidence_registry),
            },
            "operational_memory": {
                "enabled": self.config.operational_memory_enabled,
                "runbook_store_path": (
                    "" if self._prepared is None else str(self._prepared.runbook_store_path)
                ),
                "ingest_summary": dict(self._runbook_ingest_summary),
                "last_recovery_hint": self.last_recovery_hint,
            },
            "updated_at": _utc_now(),
        }

    def _record_manifest(self) -> None:
        root = self.config.workspace_root.resolve() / "runs" / self.run_id
        _write_json(root / "session.json", self._manifest_value())

    def dry_run(self, *, max_files: int = 100_000) -> AnalysisExecutionPlan:
        """Return a read-only plan; repository sizing never changes the profile."""

        return build_execution_plan(
            self.config.repository_root,
            self.config.analysis_profile,
            code_query_runtime=self.config.code_query_runtime,
            code_tool_budget=self.config.code_tool_budget,
            document_tool_budget=self.config.document_tool_budget,
            max_files=max_files,
        )

    def prepare(self) -> PreparedSecurityIntelligence:
        if self._state in {"prepared", "running"}:
            return self.prepared
        if self._state in {"closed", "failed"}:
            raise SessionStateError("session cannot be prepared after {}".format(self._state))
        self._state = "preparing"
        workspace = self.config.workspace_root.resolve()
        run_root = workspace / "runs" / self.run_id
        if run_root.exists():
            self._state = "failed"
            self._failure = "run_id already exists"
            raise SessionPreparationError("run_id already exists; choose a new run_id")
        try:
            run_root.mkdir(parents=True, exist_ok=False)
            artifact_root = (
                self.config.code_artifact_root.resolve()
                if self.config.code_artifact_root is not None
                else workspace / "code-indexes"
            )
            runbook_store = (
                self.config.runbook_store_path.resolve()
                if self.config.runbook_store_path is not None
                else workspace / "operational-runbooks" / "runbooks.jsonl"
            )
            index_id = ""
            commit = ""
            reused_code = False
            document_index = run_root / "deferred" / "documents.json"
            document_manifest = run_root / "deferred" / "documents-manifest.json"
            reused_docs = False
            code_policy = self.config.analysis_profile.service("joern")
            if code_policy.prepares_locally:
                index_id, commit, reused_code = self._code_preparer(
                    self.config, self.run_id, run_root
                )
                self._service_states["joern"] = "prepared"
            elif code_policy.activation == "per_stage":
                self._service_states["joern"] = "deferred"
            else:
                self._service_states["joern"] = code_policy.activation
            documents_policy = self.config.analysis_profile.service("documents")
            if documents_policy.prepares_locally:
                document_index, document_manifest, reused_docs = self._document_preparer(
                    self.config, workspace
                )
                self._service_states["documents"] = "prepared"
            elif documents_policy.activation == "per_stage":
                self._service_states["documents"] = "deferred"
            else:
                self._service_states["documents"] = documents_policy.activation
            self._prepared = PreparedSecurityIntelligence(
                run_id=self.run_id,
                source_commit=commit,
                code_index_id=index_id,
                code_artifact_root=artifact_root,
                document_index_path=document_index,
                document_manifest_path=document_manifest,
                run_root=run_root,
                session_manifest_path=run_root / "session.json",
                runbook_store_path=runbook_store,
                reused_code_index=reused_code,
                reused_document_index=reused_docs,
            )
            self._evidence_registry = EvidenceRegistry(
                run_root / "evidence" / "registry.jsonl"
            )
            self._state = "prepared"
            self._record_manifest()
            return self._prepared
        except Exception as exc:
            self._state = "failed"
            self._failure = "{}: {}".format(type(exc).__name__, str(exc))[:1000]
            self._record_manifest()
            if isinstance(exc, SessionLifecycleError):
                raise
            raise SessionPreparationError("session preparation failed: {}".format(exc)) from exc

    def _prepare_code_index(
        self, config: SecurityIntelligenceConfig, run_id: str, run_root: Path
    ) -> tuple[str, str, bool]:
        try:
            from code_knowledge.joern import DockerJoernProvider, SubprocessDockerJoernRunner
            from code_knowledge.security_contracts import IndexManifest, IndexRequest
            from code_knowledge.source_access import repository_identity
            from execution_audit import DurableAuditJournal
        except ImportError as exc:
            raise SessionDependencyError(
                "code preparation requires dig-security-code-mcp>=1,<2"
            ) from exc
        repository = config.repository_root.resolve(strict=True)
        if not repository.is_dir():
            raise SessionPreparationError("repository_root must be a directory")
        commit = _git(repository, "rev-parse", "HEAD")
        if config.expected_commit and commit != config.expected_commit:
            raise SessionPreparationError("repository HEAD does not match expected_commit")
        artifact_root = (
            config.code_artifact_root.resolve()
            if config.code_artifact_root is not None
            else config.workspace_root.resolve() / "code-indexes"
        )
        journal = DurableAuditJournal(run_root / "joern.jsonl", task_id=run_id)
        provider = DockerJoernProvider(
            artifact_root,
            runner=SubprocessDockerJoernRunner(audit_journal=journal),
        )
        identity = repository_identity(repository)
        desired_metadata = {
            "languages": list(config.code_languages),
            "include_paths": list(config.code_include_paths),
            "exclude_paths": list(config.code_exclude_paths),
        }
        if artifact_root.is_dir() and not config.force_code_reindex:
            for manifest_path in sorted(artifact_root.glob("idx_*/manifest.json")):
                try:
                    candidate = IndexManifest.from_dict(
                        json.loads(manifest_path.read_text(encoding="utf-8"))
                    )
                    metadata = dict(candidate.metadata)
                    matches = (
                        candidate.source_commit == commit
                        and candidate.repository_identity == identity
                        and all(metadata.get(key) == value for key, value in desired_metadata.items())
                    )
                    if matches:
                        return provider.manifest(candidate.index_id).index_id, commit, True
                except Exception:
                    continue
        request = IndexRequest(
            repository_root=str(repository),
            expected_commit=commit,
            languages=config.code_languages,
            include_paths=config.code_include_paths,
            exclude_paths=config.code_exclude_paths,
            max_source_files=config.max_source_files,
            max_source_bytes=config.max_source_bytes,
        )
        return provider.index(request).index_id, commit, False

    def _prepare_document_index(
        self, config: SecurityIntelligenceConfig, workspace: Path
    ) -> tuple[Path, Path, bool]:
        from .document_preparation import prepare_session_document_index

        try:
            return prepare_session_document_index(
                config, workspace, document_fetcher=self._document_fetcher
            )
        except RuntimeError as exc:
            raise SessionDependencyError(str(exc)) from exc
        except ValueError as exc:
            raise SessionPreparationError(str(exc)) from exc

    def _mcp_subprocess_environment(self) -> dict[str, str]:
        allowed = {name.casefold() for name in self.config.mcp_environment_allowlist}
        environment = {
            name: value
            for name, value in os.environ.items()
            if name.casefold() in allowed
        }
        environment.update(self.config.mcp_environment_overrides)
        return environment

    @staticmethod
    def _stdio_gateway(
        server: StdioMcpServer, config: SecurityIntelligenceConfig
    ) -> ToolGateway:
        return StdioMcpToolGateway(
            server,
            request_timeout_seconds=config.request_timeout_seconds,
            startup_timeout_seconds=config.startup_timeout_seconds,
        )

    def _ensure_service_prepared(self, service: str) -> None:
        if service not in AVAILABLE_SERVICES:
            raise SessionStateError("service is not available in this release: {}".format(service))
        policy = self.config.analysis_profile.service(service)
        if not policy.can_activate_locally:
            raise SessionStateError(
                "service {} uses activation={} and cannot be started locally".format(
                    service, policy.activation
                )
            )
        if self._service_states.get(service) in {"prepared", "active", "activation_failed"}:
            return
        prepared = self.prepared
        try:
            if service == "joern":
                index_id, commit, reused = self._code_preparer(
                    self.config, self.run_id, prepared.run_root
                )
                self._prepared = replace(
                    prepared,
                    source_commit=commit,
                    code_index_id=index_id,
                    reused_code_index=reused,
                )
            elif service == "documents":
                index, manifest, reused = self._document_preparer(
                    self.config, self.config.workspace_root.resolve()
                )
                self._prepared = replace(
                    prepared,
                    document_index_path=index,
                    document_manifest_path=manifest,
                    reused_document_index=reused,
                )
            self._service_states[service] = "prepared"
            self._record_manifest()
        except Exception as exc:
            self._service_states[service] = "preparation_failed"
            self._record_manifest()
            if isinstance(exc, SessionLifecycleError):
                raise
            raise SessionPreparationError(
                "failed to prepare service {}: {}".format(service, exc)
            ) from exc

    def _resolved_code_runtime(self) -> str:
        topology = self.config.analysis_profile.service("joern").topology
        if topology == "configured":
            return self.config.code_query_runtime
        if topology == "run-shared":
            return "shared"
        if topology == "embedded":
            return "disposable"
        raise SessionStateError(
            "Joern topology {} cannot be started by a local Session".format(topology)
        )

    def _create_service_gateway(self, service: str) -> ToolGateway:
        self._ensure_service_prepared(service)
        prepared = self.prepared
        environment = self._mcp_subprocess_environment()
        if service == "documents":
            return self._gateway_factory(
                StdioMcpServer(
                    command=self.config.python_executable,
                    args=(
                        "-m",
                        "document_knowledge_mcp.stdio",
                        "--index",
                        str(prepared.document_index_path),
                        "--run-id",
                        self.run_id,
                        "--tool-budget",
                        str(self.config.document_tool_budget),
                        "--audit-jsonl",
                        str(prepared.run_root / "document-knowledge-mcp.jsonl"),
                    ),
                    env=environment,
                    inherit_env=False,
                    cwd=Path.cwd(),
                ),
                self.config,
            )
        if service != "joern":
            raise SessionStateError("unknown local service: {}".format(service))
        code_args = [
            "-m",
            "security_code_mcp.stdio",
            "--artifact-root",
            str(prepared.code_artifact_root),
            "--index-id",
            prepared.code_index_id,
            "--run-id",
            self.run_id,
            "--tool-budget",
            str(self.config.code_tool_budget),
            "--audit-jsonl",
            str(prepared.run_root / "security-code-mcp.jsonl"),
        ]
        worker: Any = None
        try:
            if self._resolved_code_runtime() == "shared":
                worker = self._joern_worker_factory(
                    python_executable=self.config.python_executable,
                    repository_root=self.config.repository_root,
                    artifact_root=prepared.code_artifact_root,
                    index_id=prepared.code_index_id,
                    run_id=self.run_id,
                    run_root=prepared.run_root / "joern-worker",
                    environment=environment,
                    docker_context=self.config.docker_context,
                    startup_timeout_seconds=(
                        self.config.joern_worker_startup_timeout_seconds
                    ),
                )
                session_path = worker.start()
                code_args.extend(("--joern-session-file", str(session_path)))
            gateway = self._gateway_factory(
                StdioMcpServer(
                    command=self.config.python_executable,
                    args=tuple(code_args),
                    env=environment,
                    inherit_env=False,
                    cwd=Path.cwd(),
                ),
                self.config,
            )
        except Exception:
            if worker is not None:
                try:
                    worker.close(suppress_errors=True)
                except TypeError:
                    worker.close()
            raise
        self._joern_worker = worker
        return gateway

    def activate_service(self, service: str) -> None:
        """Explicitly activate one eager, lazy, or per-stage local service."""

        name = str(service)
        if self._state not in {"starting", "running"}:
            raise SessionStateError("session must be starting or running")
        if name not in AVAILABLE_SERVICES:
            raise SessionStateError("service is not available in this release: {}".format(name))
        policy = self.config.analysis_profile.service(name)
        if not policy.can_activate_locally:
            raise SessionStateError(
                "service {} uses activation={} and cannot be activated".format(
                    name, policy.activation
                )
            )
        if self._service_states.get(name) == "active":
            return
        if self._dynamic_gateway is None:
            raise SessionStateError("session dynamic gateway is not initialized")
        child: ToolGateway | None = None
        try:
            child = self._create_service_gateway(name)
            self._dynamic_gateway.add_gateway(name, child)
        except Exception as exc:
            if child is not None:
                try:
                    child.close()
                except Exception:
                    pass
            if name == "joern" and self._joern_worker is not None:
                worker = self._joern_worker
                self._joern_worker = None
                try:
                    worker.close(suppress_errors=True)
                except TypeError:
                    worker.close()
            self._service_states[name] = "activation_failed"
            self._record_manifest()
            if isinstance(exc, SessionLifecycleError):
                raise
            raise SessionLifecycleError(
                "failed to activate service {}: {}".format(name, exc)
            ) from exc
        self._service_states[name] = "active"
        self._record_manifest()

    def start(self) -> "SecurityIntelligenceSession":
        prepared = self.prepare()
        if self._state == "running":
            return self
        self._state = "starting"
        self._dynamic_gateway = DynamicCompositeToolGateway(close_children=True)
        try:
            if self.config.operational_memory_enabled:
                from execution_audit import DurableAuditJournal, RunbookRegistry

                self._runbook_registry = RunbookRegistry(prepared.runbook_store_path)
                self._gateway = RecoveryAwareToolGateway(
                    self._dynamic_gateway,
                    registry=self._runbook_registry,
                    audit_journal=DurableAuditJournal(
                        prepared.run_root / "operational-memory.jsonl",
                        task_id=self.run_id,
                    ),
                    close_child=True,
                    max_retryable_identical_failures=(
                        self.config.max_retryable_identical_failures
                    ),
                )
            else:
                self._gateway = self._dynamic_gateway
            for service in ("joern", "documents"):
                if self.config.analysis_profile.service(service).activation == "eager":
                    self.activate_service(service)
            self._state = "running"
            self._record_manifest()
            return self
        except Exception as exc:
            gateway = self._gateway
            self._gateway = None
            self._dynamic_gateway = None
            if gateway is not None:
                try:
                    gateway.close()
                except Exception:
                    pass
            worker = self._joern_worker
            self._joern_worker = None
            if worker is not None:
                try:
                    worker.close(suppress_errors=True)
                except TypeError:
                    worker.close()
            self._state = "failed"
            self._failure = "{}: {}".format(type(exc).__name__, str(exc))[:1000]
            self._record_manifest()
            raise SessionLifecycleError("failed to start MCP sessions: {}".format(exc)) from exc

    def _running_gateway(self) -> ToolGateway:
        if self._state != "running" or self._gateway is None:
            raise SessionStateError("session must be running")
        return self._gateway

    @property
    def last_recovery_hint(self) -> Mapping[str, Any] | None:
        value = getattr(self._gateway, "last_recovery_hint", None)
        return None if value is None else dict(value)

    def list_tools(self) -> tuple[ToolDefinition, ...]:
        return self._running_gateway().list_tools()

    @property
    def evidence_registry(self) -> EvidenceRegistry:
        if self._evidence_registry is None:
            raise SessionStateError("session evidence registry is not prepared")
        return self._evidence_registry

    @property
    def last_evidence_references(self) -> tuple[EvidenceReference, ...]:
        return self._last_evidence_references

    def call_tool(self, name: str, arguments: Mapping[str, Any]) -> Mapping[str, Any]:
        gateway = self._running_gateway()
        response = gateway.call_tool(name, arguments)
        metadata = gateway.metadata(name)
        service = str(metadata.get("service") or metadata.get("gateway") or "dig")
        self._last_evidence_references = self.evidence_registry.record_tool_result(
            response, service=service
        )
        return response

    def record_recovery_outcome(
        self,
        runbook_id: str,
        *,
        success: bool,
        source_event_id: str = "",
        notes: str = "",
    ) -> Mapping[str, Any]:
        gateway = self._running_gateway()
        recorder = getattr(gateway, "record_recovery_outcome", None)
        if not callable(recorder):
            raise SessionStateError("operational memory is not enabled")
        return recorder(
            runbook_id,
            success=success,
            trace_id=self.run_id,
            source_event_id=source_event_id,
            notes=notes,
        )

    def metadata(self, tool_name: str | None = None) -> Mapping[str, Any]:
        value = {
            "service": self.gateway_name,
            "gateway": self.gateway_name,
            "transport": "session",
            "run_id": self.run_id,
            "state": self._state,
        }
        if self._prepared is not None:
            value.update(
                {
                    "source_commit": self._prepared.source_commit,
                    "code_index_id": self._prepared.code_index_id,
                    "session_manifest": str(self._prepared.session_manifest_path),
                }
            )
        if self._state == "running":
            value["child"] = dict(self._running_gateway().metadata(tool_name))
        return value

    def close(self) -> None:
        if self._state == "closed":
            return
        gateway = self._gateway
        self._gateway = None
        self._dynamic_gateway = None
        worker = self._joern_worker
        self._joern_worker = None
        close_error: Exception | None = None
        try:
            for resource in (gateway, worker):
                if resource is not None:
                    try:
                        resource.close()
                    except Exception as exc:
                        if close_error is None:
                            close_error = exc
            if self._runbook_registry is not None and self._prepared is not None:
                try:
                    self._runbook_ingest_summary = self._runbook_registry.ingest_journals(
                        self._prepared.run_root.glob("*.jsonl")
                    )
                except Exception as exc:
                    self._runbook_ingest_summary = {
                        "status": "failed",
                        "error": "{}: {}".format(type(exc).__name__, str(exc))[:1000],
                    }
        finally:
            for service, state in tuple(self._service_states.items()):
                if state == "active":
                    self._service_states[service] = "closed"
            self._state = "closed"
            self._record_manifest()
        if close_error is not None:
            raise SessionLifecycleError(
                "failed to close MCP session resource: {}".format(close_error)
            ) from close_error

    def __enter__(self) -> "SecurityIntelligenceSession":
        return self.start()

    def __exit__(self, exc_type: Any, exc: Any, traceback: Any) -> None:
        self.close()

