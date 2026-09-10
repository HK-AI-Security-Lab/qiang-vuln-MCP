"""Manual analyzer service profiles and read-only repository sizing plans."""

from __future__ import annotations

import json
import os
from dataclasses import dataclass, field, replace
from pathlib import Path
from types import MappingProxyType
from typing import Any, Iterable, Mapping, Sequence


PROFILE_SCHEMA_VERSION = "1.0"
PLAN_SCHEMA_VERSION = "1.0"
SERVICE_NAMES = ("documents", "joern")
AVAILABLE_SERVICES = frozenset({"documents", "joern"})
ACTIVATION_MODES = frozenset({"off", "eager", "lazy", "per_stage", "external"})
TOPOLOGIES = frozenset(
    {"configured", "embedded", "run-shared", "pooled", "remote", "external"}
)
SOURCE_SUFFIXES = MappingProxyType(
    {
        ".c": "c",
        ".h": "c_cpp_header",
        ".cc": "cpp",
        ".cpp": "cpp",
        ".cxx": "cpp",
        ".hpp": "cpp",
        ".java": "java",
        ".kt": "kotlin",
        ".kts": "kotlin",
        ".go": "go",
        ".rs": "rust",
        ".py": "python",
        ".js": "javascript",
        ".jsx": "javascript",
        ".ts": "typescript",
        ".tsx": "typescript",
        ".cs": "csharp",
        ".php": "php",
        ".rb": "ruby",
        ".swift": "swift",
        ".scala": "scala",
    }
)
IGNORED_DIRECTORY_NAMES = frozenset(
    {
        ".git",
        ".hg",
        ".svn",
        ".venv",
        "venv",
        "node_modules",
        "vendor",
        "third_party",
        "build",
        "dist",
        "target",
        "out",
        "__pycache__",
    }
)


class AnalysisProfileError(ValueError):
    """A profile, override, or repository inventory is invalid."""


@dataclass(frozen=True)
class ServicePolicy:
    """How one analyzer capability may be activated for a run."""

    activation: str = "off"
    topology: str = "configured"
    required: bool = False

    def __post_init__(self) -> None:
        if self.activation not in ACTIVATION_MODES:
            raise AnalysisProfileError(
                "unsupported activation mode: {}".format(self.activation)
            )
        if self.topology not in TOPOLOGIES:
            raise AnalysisProfileError("unsupported topology: {}".format(self.topology))
        if type(self.required) is not bool:
            raise AnalysisProfileError("service policy required must be a boolean")
        if self.activation == "external" and self.topology not in {"external", "remote"}:
            raise AnalysisProfileError(
                "external activation requires external or remote topology"
            )
        if self.topology in {"external", "remote"} and self.activation not in {
            "off",
            "external",
        }:
            raise AnalysisProfileError(
                "external or remote topology requires off or external activation"
            )

    @property
    def prepares_locally(self) -> bool:
        return self.activation in {"eager", "lazy"}

    @property
    def can_activate_locally(self) -> bool:
        return self.activation in {"eager", "lazy", "per_stage"}

    def to_dict(self) -> dict[str, Any]:
        return {
            "activation": self.activation,
            "topology": self.topology,
            "required": self.required,
        }

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "ServicePolicy":
        return cls(
            activation=str(value.get("activation", "off")),
            topology=str(value.get("topology", "configured")),
            required=value.get("required", False),
        )


@dataclass(frozen=True)
class AnalysisProfile:
    """Explicit analyzer selection. Repository size never mutates this value."""

    name: str
    services: Mapping[str, ServicePolicy] = field(default_factory=dict)
    schema_version: str = PROFILE_SCHEMA_VERSION

    def __post_init__(self) -> None:
        if not str(self.name).strip():
            raise AnalysisProfileError("analysis profile name is required")
        if str(self.schema_version).split(".", 1)[0] != "1":
            raise AnalysisProfileError(
                "unsupported analysis profile schema_version: {}".format(
                    self.schema_version
                )
            )
        unknown = sorted(set(self.services) - set(SERVICE_NAMES))
        if unknown:
            raise AnalysisProfileError(
                "unknown analyzer services: {}".format(", ".join(unknown))
            )
        normalized = {
            service: (
                policy
                if isinstance(policy, ServicePolicy)
                else ServicePolicy.from_mapping(policy)
            )
            for service, policy in self.services.items()
        }
        for service in SERVICE_NAMES:
            normalized.setdefault(service, ServicePolicy())
        object.__setattr__(self, "name", str(self.name).strip())
        object.__setattr__(self, "services", MappingProxyType(normalized))

    def service(self, name: str) -> ServicePolicy:
        try:
            return self.services[str(name)]
        except KeyError as exc:
            raise AnalysisProfileError("unknown analyzer service: {}".format(name)) from exc

    def with_service(
        self,
        name: str,
        *,
        activation: str | None = None,
        topology: str | None = None,
        required: bool | None = None,
    ) -> "AnalysisProfile":
        current = self.service(name)
        policies = dict(self.services)
        policies[name] = replace(
            current,
            activation=current.activation if activation is None else activation,
            topology=current.topology if topology is None else topology,
            required=current.required if required is None else required,
        )
        return AnalysisProfile(
            name=self.name,
            services=policies,
            schema_version=self.schema_version,
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "name": self.name,
            "services": {
                service: self.services[service].to_dict() for service in SERVICE_NAMES
            },
        }

    @classmethod
    def from_mapping(cls, value: Mapping[str, Any]) -> "AnalysisProfile":
        raw_services = value.get("services", {})
        if not isinstance(raw_services, Mapping):
            raise AnalysisProfileError("analysis profile services must be an object")
        base_name = str(value.get("base", "")).strip()
        if base_name:
            base = builtin_profile(base_name)
            policies = dict(base.services)
            for service, policy in raw_services.items():
                if not isinstance(policy, Mapping):
                    raise AnalysisProfileError(
                        "service policy {} must be an object".format(service)
                    )
                current = policies.get(str(service), ServicePolicy())
                policies[str(service)] = ServicePolicy(
                    activation=str(policy.get("activation", current.activation)),
                    topology=str(policy.get("topology", current.topology)),
                    required=policy.get("required", current.required),
                )
        else:
            policies = {
                str(service): ServicePolicy.from_mapping(policy)
                for service, policy in raw_services.items()
                if isinstance(policy, Mapping)
            }
            invalid = [
                str(service)
                for service, policy in raw_services.items()
                if not isinstance(policy, Mapping)
            ]
            if invalid:
                raise AnalysisProfileError(
                    "service policies must be objects: {}".format(", ".join(invalid))
                )
        return cls(
            name=str(value.get("name") or base_name or "custom"),
            services=policies,
            schema_version=str(value.get("schema_version", PROFILE_SCHEMA_VERSION)),
        )

    @classmethod
    def load(cls, path: str | Path) -> "AnalysisProfile":
        source = Path(path).resolve(strict=True)
        try:
            value = json.loads(source.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError) as exc:
            raise AnalysisProfileError(
                "failed to load analysis profile {}: {}".format(source, exc)
            ) from exc
        if not isinstance(value, Mapping):
            raise AnalysisProfileError("analysis profile document must be an object")
        return cls.from_mapping(value)


def builtin_profile(name: str) -> AnalysisProfile:
    key = str(name).strip().lower()
    profiles = {
        "full": {
            "documents": ServicePolicy("eager", "embedded"),
            "joern": ServicePolicy("eager", "configured"),
        },
        "small": {
            "documents": ServicePolicy("eager", "embedded"),
            "joern": ServicePolicy("off", "configured"),
        },
        "medium": {
            "documents": ServicePolicy("eager", "embedded"),
            "joern": ServicePolicy("lazy", "run-shared"),
        },
        "large": {
            "documents": ServicePolicy("per_stage", "embedded"),
            "joern": ServicePolicy("external", "remote"),
        },
    }
    try:
        return AnalysisProfile(name=key, services=profiles[key])
    except KeyError as exc:
        raise AnalysisProfileError(
            "unknown built-in profile {}; expected full, small, medium, or large".format(
                name
            )
        ) from exc


def coerce_analysis_profile(
    value: AnalysisProfile | Mapping[str, Any] | str,
) -> AnalysisProfile:
    if isinstance(value, AnalysisProfile):
        return value
    if isinstance(value, Mapping):
        return AnalysisProfile.from_mapping(value)
    return builtin_profile(str(value))


@dataclass(frozen=True)
class RepositoryInventory:
    repository_root: Path
    file_count: int
    total_bytes: int
    source_file_count: int
    source_bytes: int
    language_files: Mapping[str, int]
    ignored_directory_count: int
    inaccessible_entry_count: int
    truncated: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "repository_root": str(self.repository_root),
            "file_count": self.file_count,
            "total_bytes": self.total_bytes,
            "source_file_count": self.source_file_count,
            "source_bytes": self.source_bytes,
            "language_files": dict(self.language_files),
            "ignored_directory_count": self.ignored_directory_count,
            "inaccessible_entry_count": self.inaccessible_entry_count,
            "truncated": self.truncated,
        }


def inventory_repository(
    repository_root: str | Path,
    *,
    max_files: int = 100_000,
) -> RepositoryInventory:
    if type(max_files) is not int or max_files < 1:
        raise AnalysisProfileError("max_files must be a positive integer")
    root = Path(repository_root).resolve(strict=True)
    if not root.is_dir():
        raise AnalysisProfileError("repository_root must be a directory")
    file_count = 0
    total_bytes = 0
    source_file_count = 0
    source_bytes = 0
    ignored_directory_count = 0
    inaccessible_entry_count = 0
    language_files: dict[str, int] = {}
    truncated = False
    for current, directories, files in os.walk(root, topdown=True, followlinks=False):
        kept = []
        for directory in directories:
            if directory in IGNORED_DIRECTORY_NAMES:
                ignored_directory_count += 1
            else:
                kept.append(directory)
        directories[:] = kept
        for filename in files:
            if file_count >= max_files:
                truncated = True
                directories[:] = []
                break
            path = Path(current) / filename
            try:
                if path.is_symlink():
                    continue
                size = path.stat().st_size
            except OSError:
                inaccessible_entry_count += 1
                continue
            file_count += 1
            total_bytes += size
            language = SOURCE_SUFFIXES.get(path.suffix.lower())
            if language is not None:
                source_file_count += 1
                source_bytes += size
                language_files[language] = language_files.get(language, 0) + 1
        if truncated:
            break
    return RepositoryInventory(
        repository_root=root,
        file_count=file_count,
        total_bytes=total_bytes,
        source_file_count=source_file_count,
        source_bytes=source_bytes,
        language_files=MappingProxyType(dict(sorted(language_files.items()))),
        ignored_directory_count=ignored_directory_count,
        inaccessible_entry_count=inaccessible_entry_count,
        truncated=truncated,
    )


@dataclass(frozen=True)
class ProfileRecommendation:
    suggested_profile: str
    inventory: RepositoryInventory
    reasons: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "suggested_profile": self.suggested_profile,
            "reasons": list(self.reasons),
            "inventory": self.inventory.to_dict(),
        }


def recommend_profile(inventory: RepositoryInventory) -> ProfileRecommendation:
    mib = 1024 * 1024
    if inventory.truncated:
        name = "large"
        reasons = (
            "inventory reached the scan bound; treat repository as large",
            "use component scopes or external workers before deep analysis",
        )
    elif inventory.source_file_count <= 2_000 and inventory.source_bytes <= 50 * mib:
        name = "small"
        reasons = (
            "source inventory is within 2,000 files and 50 MiB",
            "start with lightweight services and enable Joern manually when needed",
        )
    elif inventory.source_file_count <= 20_000 and inventory.source_bytes <= 500 * mib:
        name = "medium"
        reasons = (
            "source inventory is within 20,000 files and 500 MiB",
            "prepare reusable indexes and defer the shared Joern worker",
        )
    else:
        name = "large"
        reasons = (
            "source inventory exceeds the medium repository threshold",
            "prefer component scopes, per-stage activation, and remote or pooled workers",
        )
    return ProfileRecommendation(name, inventory, reasons)


@dataclass(frozen=True)
class ServiceExecutionPlan:
    service: str
    available: bool
    policy: ServicePolicy
    resolved_topology: str
    actions: tuple[str, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "service": self.service,
            "available": self.available,
            "activation": self.policy.activation,
            "topology": self.policy.topology,
            "resolved_topology": self.resolved_topology,
            "required": self.policy.required,
            "actions": list(self.actions),
        }


@dataclass(frozen=True)
class AnalysisExecutionPlan:
    profile: AnalysisProfile
    recommendation: ProfileRecommendation
    services: tuple[ServiceExecutionPlan, ...]
    budgets: Mapping[str, int]
    warnings: tuple[str, ...]
    schema_version: str = PLAN_SCHEMA_VERSION

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "selected_profile": self.profile.to_dict(),
            "recommendation": self.recommendation.to_dict(),
            "selection_is_manual": True,
            "services": [service.to_dict() for service in self.services],
            "budgets": dict(self.budgets),
            "warnings": list(self.warnings),
        }


def build_execution_plan(
    repository_root: str | Path,
    profile: AnalysisProfile | Mapping[str, Any] | str = "full",
    *,
    code_query_runtime: str = "shared",
    code_tool_budget: int = 12,
    document_tool_budget: int = 8,
    max_files: int = 100_000,
    available_services: Iterable[str] = AVAILABLE_SERVICES,
) -> AnalysisExecutionPlan:
    if code_query_runtime not in {"shared", "disposable"}:
        raise AnalysisProfileError("code_query_runtime must be shared or disposable")
    if type(code_tool_budget) is not int or code_tool_budget < 1:
        raise AnalysisProfileError("code_tool_budget must be a positive integer")
    if type(document_tool_budget) is not int or document_tool_budget < 1:
        raise AnalysisProfileError("document_tool_budget must be a positive integer")
    selected = coerce_analysis_profile(profile)
    available_service_names = frozenset(map(str, available_services))
    unknown_available = available_service_names.difference(SERVICE_NAMES)
    if unknown_available:
        raise AnalysisProfileError(
            "unknown available services: {}".format(", ".join(sorted(unknown_available)))
        )
    recommendation = recommend_profile(
        inventory_repository(repository_root, max_files=max_files)
    )
    warnings: list[str] = []
    if selected.name != recommendation.suggested_profile:
        warnings.append(
            "repository suggests profile {!r}; explicit profile {!r} remains authoritative".format(
                recommendation.suggested_profile, selected.name
            )
        )
    plans: list[ServiceExecutionPlan] = []
    for service in SERVICE_NAMES:
        policy = selected.service(service)
        available = service in available_service_names
        resolved = policy.topology
        if service == "joern" and resolved == "configured":
            resolved = "run-shared" if code_query_runtime == "shared" else "embedded"
        if not available and policy.activation not in {"off", "external"}:
            actions = ("provider_unavailable",)
            warnings.append(
                "{} is selected but no provider is registered".format(service)
            )
        elif policy.activation == "off":
            actions = ("skip",)
        elif policy.activation == "external":
            actions = ("managed_by_external_harness",)
        elif policy.activation == "per_stage":
            actions = ("await_explicit_activation", "prepare_on_activation")
        elif policy.activation == "lazy":
            actions = ("prepare_index", "await_explicit_activation")
        elif service == "documents":
            actions = ("prepare_document_index", "start_document_mcp")
        elif service == "joern":
            worker = (
                "start_run_shared_worker"
                if resolved == "run-shared"
                else "use_disposable_query_runtime"
            )
            actions = ("prepare_joern_index", worker, "start_code_mcp")
        else:
            actions = ("start_provider",)
        plans.append(
            ServiceExecutionPlan(service, available, policy, resolved, actions)
        )
    return AnalysisExecutionPlan(
        profile=selected,
        recommendation=recommendation,
        services=tuple(plans),
        budgets=MappingProxyType(
            {
                "code_tools": code_tool_budget,
                "document_tools": document_tool_budget,
            }
        ),
        warnings=tuple(warnings),
    )


def apply_service_overrides(
    profile: AnalysisProfile,
    overrides: Sequence[str],
) -> AnalysisProfile:
    result = profile
    for raw in overrides:
        service, separator, setting = str(raw).partition("=")
        activation, topology_separator, topology = setting.partition(":")
        if not separator or not service or not activation:
            raise AnalysisProfileError(
                "service override must use SERVICE=ACTIVATION[:TOPOLOGY]"
            )
        result = result.with_service(
            service,
            activation=activation,
            topology=topology if topology_separator else None,
        )
    return result
