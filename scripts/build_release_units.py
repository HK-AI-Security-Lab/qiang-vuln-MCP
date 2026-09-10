"""Verify frozen contracts and build the three independent MCP wheels."""

from __future__ import annotations

import argparse
import shutil
import subprocess
import sys
import tempfile
import tomllib
import zipfile
from pathlib import Path
from typing import Sequence

from freeze_mcp_protocol import DEFAULT_OUTPUT, encoded_manifest
from sync_release_units import MAPPINGS, check as check_release_sources


ROOT = Path(__file__).resolve().parents[1]
UNITS = tuple(MAPPINGS)
FORBIDDEN_WHEEL_MEMBERS = {
    "dig-security-code-mcp": frozenset({
        "code_knowledge/contracts.py",
        "code_knowledge/openant.py",
        "code_knowledge/readonly.py",
        "code_knowledge/store.py",
    }),
    "dig-document-knowledge-mcp": frozenset({
        "knowledge/contracts.py",
        "knowledge/extractor.py",
        "knowledge/ingestion.py",
        "knowledge/quality.py",
        "knowledge/store.py",
        "knowledge/structural.py",
    }),
}


def _project_version(unit: str) -> str:
    return tomllib.loads(
        (ROOT / "packages" / unit / "pyproject.toml").read_text(encoding="utf-8")
    )["project"]["version"]


def _validate_wheel_contents(output: Path, units: Sequence[str]) -> None:
    for unit in units:
        prefix = unit.replace("-", "_") + "-" + _project_version(unit) + "-"
        matches = sorted(path for path in output.glob("*.whl") if path.name.startswith(prefix))
        if not matches:
            raise RuntimeError("current wheel is missing for {}".format(unit))
        with zipfile.ZipFile(matches[-1]) as archive:
            members = set(archive.namelist())
        forbidden = members & FORBIDDEN_WHEEL_MEMBERS.get(unit, frozenset())
        if forbidden:
            raise RuntimeError(
                "frozen legacy modules leaked into {}: {}".format(
                    unit, ", ".join(sorted(forbidden))
                )
            )


def _check_protocol() -> None:
    if not DEFAULT_OUTPUT.is_file():
        raise RuntimeError("frozen protocol manifest is missing")
    if DEFAULT_OUTPUT.read_text(encoding="utf-8") != encoded_manifest():
        raise RuntimeError("current frozen protocol manifest has drifted")


def build(output: Path, units: Sequence[str]) -> list[Path]:
    _check_protocol()
    check_release_sources(units)
    output.mkdir(parents=True, exist_ok=True)
    existing_current: list[Path] = []
    for unit in units:
        prefix = unit.replace("-", "_") + "-" + _project_version(unit) + "-"
        existing_current.extend(output.glob(prefix + "*.whl"))
    if existing_current:
        raise RuntimeError(
            "refusing to overwrite released wheel(s); bump the package version first: {}".format(
                ", ".join(sorted(path.name for path in existing_current))
            )
        )
    before = {path.resolve() for path in output.glob("*.whl")}
    for unit in units:
        with tempfile.TemporaryDirectory(prefix="dig-release-build-") as stage_value:
            staged_unit = Path(stage_value) / unit
            shutil.copytree(
                ROOT / "packages" / unit,
                staged_unit,
                ignore=shutil.ignore_patterns(
                    "build", "dist", "*.egg-info", "__pycache__", "*.pyc"
                ),
            )
            subprocess.run(
                [
                    sys.executable,
                    "-m",
                    "pip",
                    "wheel",
                    "--no-deps",
                    "--no-build-isolation",
                    "--wheel-dir",
                    str(output.resolve()),
                    str(staged_unit.resolve()),
                ],
                cwd=ROOT,
                check=True,
            )
    wheels = sorted(path.resolve() for path in output.glob("*.whl"))
    produced = [path for path in wheels if path not in before]
    # Rebuilding an identical filename overwrites it, so validate the complete
    # expected wheel set instead of requiring every path to be newly named.
    normalized = {path.name.replace("-", "_") for path in wheels}
    expected_prefixes = {
        unit.replace("-", "_")
        + "_"
        + _project_version(unit)
        for unit in units
    }
    missing = [
        prefix
        for prefix in expected_prefixes
        if not any(name.startswith(prefix) for name in normalized)
    ]
    if missing:
        raise RuntimeError("missing built wheels: {}".format(", ".join(missing)))
    _validate_wheel_contents(output, units)
    current: list[Path] = []
    for unit in units:
        prefix = unit.replace("-", "_") + "-" + _project_version(unit) + "-"
        matches = sorted(
            path.resolve()
            for path in output.glob("*.whl")
            if path.name.startswith(prefix)
        )
        current.append(matches[-1])
    return current


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument(
        "--output",
        type=Path,
        default=ROOT / "dist",
    )
    parser.add_argument("units", nargs="*", metavar="UNIT")
    args = parser.parse_args(argv)
    unknown = sorted(set(args.units) - set(UNITS))
    if unknown:
        parser.error("unknown release unit: {}".format(", ".join(unknown)))
    units = tuple(args.units) or UNITS
    for wheel in build(args.output, units):
        print(wheel)


if __name__ == "__main__":
    main()

