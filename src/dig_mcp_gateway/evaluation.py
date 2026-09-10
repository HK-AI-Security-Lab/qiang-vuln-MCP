"""Offline fixture evaluation for analyzer normalization and coverage."""

from __future__ import annotations

import json
import tempfile
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Mapping

from .analyzer_adapters import SarifFileProvider
from .analyzers import AnalyzerError, AnalyzerRequest, AnalyzerResult, canonical_json
from .repo_index import ScipJsonProvider


FIXTURE_SUITE_SCHEMA_VERSION = "1.0"
EVALUATION_REPORT_SCHEMA_VERSION = "1.0"


def _safe_child(root: Path, relative: str, *, directory: bool) -> Path:
    candidate = (root / relative).resolve()
    try:
        candidate.relative_to(root.resolve())
    except ValueError as exc:
        raise AnalyzerError("fixture path escapes suite root") from exc
    valid = candidate.is_dir() if directory else candidate.is_file()
    if not valid:
        raise AnalyzerError("fixture path does not exist: {}".format(relative))
    return candidate


def _signature(value: Mapping[str, Any], *, observed: bool) -> tuple[Any, ...]:
    if observed:
        provenance = value.get("provenance", {})
        data = value.get("data", {})
        locations = value.get("locations", [])
        location = locations[0] if isinstance(locations, list) and locations else {}
        return (
            str(provenance.get("service", "")) if isinstance(provenance, Mapping) else "",
            str(value.get("kind", "")),
            str(data.get("rule_id", "")) if isinstance(data, Mapping) else "",
            str(data.get("symbol", "")) if isinstance(data, Mapping) else "",
            str(location.get("path", "")) if isinstance(location, Mapping) else "",
            int(location.get("start_line", 0)) if isinstance(location, Mapping) else 0,
        )
    return (
        str(value.get("service", "")),
        str(value.get("kind", "")),
        str(value.get("rule_id", "")),
        str(value.get("symbol", "")),
        str(value.get("path", "")),
        int(value.get("start_line", 0)),
    )


def _semantic_signature(signature: tuple[Any, ...]) -> tuple[Any, ...]:
    return signature[:4]


@dataclass(frozen=True)
class FixtureCaseResult:
    case_id: str
    provider_status: str
    expected: int
    observed: int
    true_positive: int
    false_positive: int
    false_negative: int
    semantic_matches: int
    exact_location_matches: int
    deterministic: bool
    diagnostics: tuple[str, ...] = ()

    def to_dict(self) -> dict[str, Any]:
        return {
            "case_id": self.case_id,
            "provider_status": self.provider_status,
            "expected": self.expected,
            "observed": self.observed,
            "true_positive": self.true_positive,
            "false_positive": self.false_positive,
            "false_negative": self.false_negative,
            "semantic_matches": self.semantic_matches,
            "exact_location_matches": self.exact_location_matches,
            "deterministic": self.deterministic,
            "diagnostics": list(self.diagnostics),
        }


@dataclass(frozen=True)
class FixtureEvaluationReport:
    suite: str
    cases: tuple[FixtureCaseResult, ...]
    schema_version: str = EVALUATION_REPORT_SCHEMA_VERSION

    @property
    def metrics(self) -> dict[str, Any]:
        tp = sum(item.true_positive for item in self.cases)
        fp = sum(item.false_positive for item in self.cases)
        fn = sum(item.false_negative for item in self.cases)
        semantic = sum(item.semantic_matches for item in self.cases)
        exact = sum(item.exact_location_matches for item in self.cases)
        precision = tp / (tp + fp) if tp + fp else 1.0
        recall = tp / (tp + fn) if tp + fn else 1.0
        f1 = 2 * precision * recall / (precision + recall) if precision + recall else 0.0
        return {
            "case_count": len(self.cases),
            "provider_success_rate": (
                sum(item.provider_status == "ok" for item in self.cases) / len(self.cases)
                if self.cases
                else 1.0
            ),
            "precision": precision,
            "recall": recall,
            "f1": f1,
            "location_accuracy": exact / semantic if semantic else 1.0,
            "deterministic": all(item.deterministic for item in self.cases),
            "true_positive": tp,
            "false_positive": fp,
            "false_negative": fn,
        }

    @property
    def passed(self) -> bool:
        metrics = self.metrics
        return bool(
            metrics["provider_success_rate"] == 1.0
            and metrics["precision"] == 1.0
            and metrics["recall"] == 1.0
            and metrics["location_accuracy"] == 1.0
            and metrics["deterministic"]
        )

    def to_dict(self) -> dict[str, Any]:
        return {
            "schema_version": self.schema_version,
            "suite": self.suite,
            "passed": self.passed,
            "metrics": self.metrics,
            "cases": [item.to_dict() for item in self.cases],
        }


def _run_case(
    suite_root: Path,
    case: Mapping[str, Any],
    workspace: Path,
) -> FixtureCaseResult:
    case_id = str(case.get("case_id") or "")
    if not case_id:
        raise AnalyzerError("fixture case_id is required")
    repository = _safe_child(suite_root, str(case.get("repository", "")), directory=True)
    artifact = _safe_child(suite_root, str(case.get("artifact", "")), directory=False)
    artifact_format = str(case.get("format") or "")
    service = str(case.get("service") or "")
    if artifact_format == "sarif":
        if service not in {"semgrep", "codeql"}:
            raise AnalyzerError("SARIF fixture service must be semgrep or codeql")
        provider = SarifFileProvider(service, artifact)
    elif artifact_format == "scip-json":
        if service != "repo_index":
            raise AnalyzerError("SCIP fixture service must be repo_index")
        provider = ScipJsonProvider(artifact)
    else:
        raise AnalyzerError("unsupported fixture format: {}".format(artifact_format))
    request = AnalyzerRequest(
        repository_root=repository,
        workspace=workspace / case_id,
        run_id=case_id,
        snapshot_id=str(case.get("snapshot_id") or "fixture-snapshot"),
    )
    first = provider.analyze(request)
    second = provider.analyze(request)
    deterministic = canonical_json(list(first.evidence)) == canonical_json(list(second.evidence))
    expected_raw = case.get("expected", [])
    if not isinstance(expected_raw, list) or not all(isinstance(item, Mapping) for item in expected_raw):
        raise AnalyzerError("fixture expected must be an array of objects")
    expected = {_signature(item, observed=False) for item in expected_raw}
    observed = {_signature(item, observed=True) for item in first.evidence}
    true_positive = len(expected & observed)
    observed_semantic = {_semantic_signature(item) for item in observed}
    semantic_matches = sum(
        _semantic_signature(signature) in observed_semantic for signature in expected
    )
    exact_locations = true_positive
    return FixtureCaseResult(
        case_id=case_id,
        provider_status=first.status,
        expected=len(expected),
        observed=len(observed),
        true_positive=true_positive,
        false_positive=len(observed - expected),
        false_negative=len(expected - observed),
        semantic_matches=semantic_matches,
        exact_location_matches=exact_locations,
        deterministic=deterministic,
        diagnostics=tuple(first.diagnostics),
    )


def evaluate_fixture_suite(path: str | Path) -> FixtureEvaluationReport:
    manifest_path = Path(path).resolve()
    if manifest_path.is_dir():
        manifest_path = manifest_path / "suite.json"
    try:
        manifest = json.loads(manifest_path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError) as exc:
        raise AnalyzerError("unable to read fixture suite: {}".format(exc)) from exc
    if not isinstance(manifest, Mapping):
        raise AnalyzerError("fixture suite root must be an object")
    if str(manifest.get("schema_version")) != FIXTURE_SUITE_SCHEMA_VERSION:
        raise AnalyzerError("unsupported fixture suite schema_version")
    cases = manifest.get("cases")
    if not isinstance(cases, list) or not cases:
        raise AnalyzerError("fixture suite cases must be a non-empty array")
    suite_root = manifest_path.parent
    with tempfile.TemporaryDirectory(prefix="dig-analyzer-eval-") as temporary:
        results = tuple(
            _run_case(suite_root, item, Path(temporary))
            for item in cases
            if isinstance(item, Mapping)
        )
    if len(results) != len(cases):
        raise AnalyzerError("fixture cases must be objects")
    return FixtureEvaluationReport(
        suite=str(manifest.get("name") or manifest_path.stem),
        cases=results,
    )
