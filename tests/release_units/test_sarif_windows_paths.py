from __future__ import annotations

from pathlib import Path

from dig_mcp_gateway.sarif import normalize_sarif


def _document(uri: str):
    return {
        "version": "2.1.0",
        "runs": [
            {
                "tool": {"driver": {"name": "fixture"}},
                "results": [
                    {
                        "ruleId": "fixture/path",
                        "message": {"text": "path"},
                        "locations": [
                            {"physicalLocation": {"artifactLocation": {"uri": uri}}}
                        ],
                    }
                ],
            }
        ],
    }


def test_windows_absolute_and_file_uri_paths_become_repository_relative(
    tmp_path: Path,
) -> None:
    repository = tmp_path / "repo"
    repository.mkdir()
    source = repository / "app.py"
    source.write_text("print('ok')\n", encoding="utf-8")

    for uri in (str(source), source.as_uri()):
        evidence = normalize_sarif(
            _document(uri),
            service="semgrep",
            repository_root=repository,
            artifact_sha256="0" * 64,
        )
        assert evidence[0]["locations"][0]["path"] == "app.py"
