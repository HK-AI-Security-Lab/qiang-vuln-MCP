from __future__ import annotations

import json
from pathlib import Path

import pytest

from dig_mcp_gateway.analyzer_adapters import CodeQLProvider, SarifFileProvider, SemgrepProvider
from dig_mcp_gateway.analyzers import (
    AnalyzerRequest,
    CommandResult,
)
from dig_mcp_gateway.evidence import EvidenceRegistry
from dig_mcp_gateway.repo_index import SyntaxObservation, TreeSitterProvider
from dig_mcp_gateway.sarif import SarifError, normalize_sarif


FIXTURES = Path(__file__).resolve().parents[1] / "fixtures" / "analyzer_evaluation"


def _request(tmp_path: Path) -> AnalyzerRequest:
    repository = tmp_path / "repo"
    repository.mkdir()
    (repository / "app.py").write_text("print('fixture')\n", encoding="utf-8")
    return AnalyzerRequest(repository, tmp_path / "workspace", "run-1", "snapshot-1")


class _RecordingRunner:
    def __init__(self, sarif: Path) -> None:
        self.sarif = sarif
        self.specs = []

    def run(self, spec):
        self.specs.append(spec)
        output = next(
            (
                Path(item.split("=", 1)[1])
                for item in spec.argv
                if item.startswith("--output=")
            ),
            None,
        )
        if "--output" in spec.argv:
            output = Path(spec.argv[spec.argv.index("--output") + 1])
        if output is not None:
            output.write_text(self.sarif.read_text(encoding="utf-8"), encoding="utf-8")
        return CommandResult(0, "", "", 5)


def test_sarif_provider_normalizes_stable_evidence(tmp_path: Path) -> None:
    request = AnalyzerRequest(
        FIXTURES / "repository", tmp_path / "workspace", "fixture", "snapshot-1"
    )
    provider = SarifFileProvider("semgrep", FIXTURES / "semgrep.sarif")

    first = provider.analyze(request)
    second = provider.analyze(request)

    assert first.status == "ok"
    assert len(first.evidence) == 2
    assert [item["evidence_id"] for item in first.evidence] == [
        item["evidence_id"] for item in second.evidence
    ]
    assert first.evidence[0]["locations"][0]["path"] == "app.py"
    assert first.evidence[0]["provenance"]["artifact_sha256"]


def test_sarif_rejects_repository_escape(tmp_path: Path) -> None:
    document = {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "fixture"}},
                "results": [
                    {
                        "ruleId": "escape",
                        "message": {"text": "escape"},
                        "locations": [
                            {"physicalLocation": {"artifactLocation": {"uri": "../secret.py"}}}
                        ],
                    }
                ],
            }
        ],
    }
    with pytest.raises(SarifError, match="repository-relative"):
        normalize_sarif(
            document,
            service="semgrep",
            repository_root=tmp_path,
            artifact_sha256="0" * 64,
        )


def test_semgrep_and_codeql_adapters_use_argv_runner(tmp_path: Path) -> None:
    request = _request(tmp_path)
    semgrep_runner = _RecordingRunner(FIXTURES / "empty.sarif")
    semgrep = SemgrepProvider(
        ("rules/security.yml",), executable="semgrep-fixture", runner=semgrep_runner
    )
    semgrep_result = semgrep.analyze(request)

    assert semgrep_result.status == "ok"
    assert semgrep_runner.specs[0].argv[:2] == ("semgrep-fixture", "scan")
    assert "--config" in semgrep_runner.specs[0].argv

    codeql_request = AnalyzerRequest(
        request.repository_root, tmp_path / "codeql-workspace", "run-2", "snapshot-1"
    )
    codeql_runner = _RecordingRunner(FIXTURES / "empty.sarif")
    codeql = CodeQLProvider(
        ("python",),
        ("security-extended",),
        executable="codeql-fixture",
        runner=codeql_runner,
    )
    codeql_result = codeql.analyze(codeql_request)

    assert codeql_result.status == "ok"
    assert codeql_runner.specs[0].argv[1:3] == ("database", "create")
    assert codeql_runner.specs[1].argv[1:3] == ("database", "analyze")


class _TreeSitterFixtureBackend:
    name = "tree-sitter-python"
    version = "fixture-1"

    def observe(self, path: Path, source: bytes):
        assert source
        yield SyntaxObservation(path.name, "function", "entry", 1, symbol="entry")


def test_tree_sitter_provider_records_evidence(tmp_path: Path) -> None:
    request = _request(tmp_path)
    provider = TreeSitterProvider({".py": _TreeSitterFixtureBackend()})
    evidence_registry = EvidenceRegistry(tmp_path / "evidence.jsonl")

    result = provider.analyze(request)
    evidence_registry.record(result.evidence[0], service="syntax")

    assert result.status == "ok"
    assert result.evidence[0]["kind"] == "syntax_symbol"
    assert len(evidence_registry) == 1
