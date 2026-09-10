"""Strict SARIF 2.1 normalization into DIG factual evidence."""

from __future__ import annotations

import json
import re
from pathlib import Path, PurePosixPath
from typing import Any, Mapping, Sequence
from urllib.parse import unquote, urlparse

from .analyzers import AnalyzerError, make_evidence


SARIF_VERSION = "2.1.0"
_WINDOWS_ABSOLUTE = re.compile(r"^[A-Za-z]:[/\\]")


class SarifError(AnalyzerError):
    """A SARIF document cannot be normalized safely."""


def load_sarif(path: str | Path) -> dict[str, Any]:
    try:
        value = json.loads(Path(path).read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise SarifError("unable to read SARIF: {}".format(exc)) from exc
    if not isinstance(value, dict):
        raise SarifError("SARIF root must be an object")
    return value


def _relative_path(uri: str, repository_root: Path) -> str:
    raw = unquote(str(uri)).replace("\\", "/")
    if _WINDOWS_ABSOLUTE.match(raw):
        candidate = raw
    else:
        parsed = urlparse(raw)
        if parsed.scheme not in {"", "file"}:
            raise SarifError("unsupported artifact URI scheme: {}".format(parsed.scheme))
        candidate = parsed.path if parsed.scheme == "file" else raw
        if parsed.scheme == "file" and parsed.netloc:
            candidate = "//{}{}".format(parsed.netloc, parsed.path)
        if parsed.scheme == "file" and re.match(r"^/[A-Za-z]:/", candidate):
            candidate = candidate[1:]
    if _WINDOWS_ABSOLUTE.match(candidate) or candidate.startswith("/"):
        absolute = Path(candidate).resolve()
        try:
            candidate = absolute.relative_to(repository_root.resolve()).as_posix()
        except ValueError as exc:
            raise SarifError("artifact path escapes repository root") from exc
    pure = PurePosixPath(candidate)
    if not candidate or pure.is_absolute() or ".." in pure.parts:
        raise SarifError("artifact path must be repository-relative")
    return pure.as_posix()


def _region(value: Any) -> dict[str, int]:
    source = value if isinstance(value, Mapping) else {}
    result: dict[str, int] = {}
    for sarif_name, output_name in (
        ("startLine", "start_line"),
        ("startColumn", "start_column"),
        ("endLine", "end_line"),
        ("endColumn", "end_column"),
    ):
        raw = source.get(sarif_name)
        if isinstance(raw, int) and raw > 0:
            result[output_name] = raw
    return result


def _location(value: Any, repository_root: Path) -> dict[str, Any] | None:
    if not isinstance(value, Mapping):
        return None
    physical = value.get("physicalLocation")
    if not isinstance(physical, Mapping):
        return None
    artifact = physical.get("artifactLocation")
    if not isinstance(artifact, Mapping) or not artifact.get("uri"):
        return None
    return {
        "path": _relative_path(str(artifact["uri"]), repository_root),
        **_region(physical.get("region")),
    }


def _message(value: Any) -> str:
    if isinstance(value, Mapping):
        for key in ("text", "markdown", "id"):
            text = value.get(key)
            if isinstance(text, str) and text.strip():
                return text.strip()[:2000]
    if isinstance(value, str) and value.strip():
        return value.strip()[:2000]
    return "Analyzer result"


def _tool(run: Mapping[str, Any]) -> tuple[str, str]:
    tool = run.get("tool")
    driver = tool.get("driver") if isinstance(tool, Mapping) else None
    if not isinstance(driver, Mapping):
        return "unknown", ""
    return str(driver.get("name") or "unknown"), str(
        driver.get("semanticVersion") or driver.get("version") or ""
    )


def _code_flow_locations(
    code_flows: Any,
    repository_root: Path,
) -> list[dict[str, Any]]:
    output: list[dict[str, Any]] = []
    if not isinstance(code_flows, Sequence) or isinstance(code_flows, (str, bytes)):
        return output
    for flow_index, flow in enumerate(code_flows):
        thread_flows = flow.get("threadFlows") if isinstance(flow, Mapping) else None
        if not isinstance(thread_flows, list):
            continue
        for thread_index, thread in enumerate(thread_flows):
            locations = thread.get("locations") if isinstance(thread, Mapping) else None
            if not isinstance(locations, list):
                continue
            for position, wrapped in enumerate(locations):
                nested = wrapped.get("location") if isinstance(wrapped, Mapping) else None
                normalized = _location(nested, repository_root)
                if normalized is not None:
                    normalized.update(
                        {
                            "flow_index": flow_index,
                            "thread_index": thread_index,
                            "step": position,
                        }
                    )
                    output.append(normalized)
    return output


def normalize_sarif(
    document: Mapping[str, Any],
    *,
    service: str,
    repository_root: str | Path,
    artifact_sha256: str,
    snapshot_id: str = "",
) -> tuple[dict[str, Any], ...]:
    if str(document.get("version")) != SARIF_VERSION:
        raise SarifError("SARIF version must be {}".format(SARIF_VERSION))
    runs = document.get("runs")
    if not isinstance(runs, list):
        raise SarifError("SARIF runs must be an array")
    root = Path(repository_root).resolve()
    output: list[dict[str, Any]] = []
    for run_index, run in enumerate(runs):
        if not isinstance(run, Mapping):
            raise SarifError("SARIF run must be an object")
        tool_name, tool_version = _tool(run)
        results = run.get("results", [])
        if not isinstance(results, list):
            raise SarifError("SARIF results must be an array")
        for result_index, result in enumerate(results):
            if not isinstance(result, Mapping):
                raise SarifError("SARIF result must be an object")
            primary: list[dict[str, Any]] = []
            raw_locations = result.get("locations", [])
            if isinstance(raw_locations, list):
                for raw in raw_locations:
                    normalized = _location(raw, root)
                    if normalized is not None:
                        primary.append(normalized)
            flow_locations = _code_flow_locations(result.get("codeFlows"), root)
            locations = primary + [item for item in flow_locations if item not in primary]
            message = _message(result.get("message"))
            rule_id = str(result.get("ruleId") or "")
            data: dict[str, Any] = {
                "rule_id": rule_id,
                "level": str(result.get("level") or "warning"),
                "message": message,
            }
            if flow_locations:
                data["code_flow"] = flow_locations
            fingerprints = result.get("partialFingerprints") or result.get("fingerprints")
            if isinstance(fingerprints, Mapping):
                data["fingerprints"] = dict(fingerprints)
            output.append(
                make_evidence(
                    service=service,
                    kind="data_flow" if flow_locations else "rule_match",
                    summary="{}: {}".format(rule_id or tool_name, message)[:2000],
                    locations=locations,
                    data=data,
                    provenance={
                        "service": service,
                        "analyzer": tool_name,
                        "analyzer_version": tool_version,
                        "artifact_sha256": artifact_sha256,
                        "sarif_run": run_index,
                        "sarif_result": result_index,
                        "snapshot_id": snapshot_id,
                    },
                    snapshot_id=snapshot_id,
                )
            )
    return tuple(output)
