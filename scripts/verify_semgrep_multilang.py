"""Run a real Semgrep Docker scan and normalize its SARIF through DIG."""

from __future__ import annotations

import argparse
import json
import subprocess
import sys
from pathlib import Path


ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from dig_mcp_gateway.analyzer_adapters import SarifFileProvider  # noqa: E402
from dig_mcp_gateway.analyzers import AnalyzerRequest  # noqa: E402


FIXTURE = ROOT / "tests" / "fixtures" / "semgrep_multilang"
DEFAULT_IMAGE = (
    "semgrep/semgrep@sha256:"
    "65dcd4408adda7c183a6b4550cb1e9b19f7f627a6fbb7e0559bd466bedc44d7b"
)
EXPECTED = {
    "rules.dig.verify.python.dynamic-eval": ("app.py", 2),
    "rules.dig.verify.c.unbounded-strcpy": ("app.c", 5),
    "rules.dig.verify.cpp.unbounded-strcpy": ("app.cpp", 5),
}


def _mount(path: Path, destination: str, *, readonly: bool = False) -> str:
    value = "type=bind,src={},dst={}".format(path.resolve(), destination)
    return value + (",readonly" if readonly else "")


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--image", default=DEFAULT_IMAGE)
    parser.add_argument(
        "--output-dir", type=Path, default=ROOT / ".artifacts" / "semgrep-multilang"
    )
    args = parser.parse_args()

    output_dir = args.output_dir.resolve()
    output_dir.mkdir(parents=True, exist_ok=True)
    sarif = output_dir / "semgrep.sarif"
    if sarif.exists():
        sarif.unlink()

    repository = FIXTURE / "repository"
    rules = FIXTURE / "rules.yml"
    command = [
        "docker",
        "run",
        "--rm",
        "--workdir",
        "/src",
        "--mount",
        _mount(repository, "/src", readonly=True),
        "--mount",
        _mount(rules, "/rules/rules.yml", readonly=True),
        "--mount",
        _mount(output_dir, "/output"),
        args.image,
        "semgrep",
        "scan",
        "--metrics=off",
        "--config",
        "/rules/rules.yml",
        "--sarif",
        "--output",
        "/output/semgrep.sarif",
        ".",
    ]
    completed = subprocess.run(command, cwd=ROOT, check=False)
    if completed.returncode != 0 or not sarif.is_file():
        return completed.returncode or 1

    request = AnalyzerRequest(
        repository_root=repository,
        workspace=output_dir,
        run_id="semgrep-multilang",
        snapshot_id="semgrep-multilang-fixture-v1",
    )
    result = SarifFileProvider("semgrep", sarif).analyze(request)
    observed = {
        item["data"]["rule_id"]: (
            item["locations"][0]["path"],
            item["locations"][0]["start_line"],
        )
        for item in result.evidence
        if item["locations"]
    }
    report = {
        "image": args.image,
        "adapter_status": result.status,
        "diagnostics": list(result.diagnostics),
        "expected": EXPECTED,
        "observed": observed,
        "passed": result.status == "ok" and observed == EXPECTED,
    }
    print(json.dumps(report, ensure_ascii=False, indent=2, sort_keys=True))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
