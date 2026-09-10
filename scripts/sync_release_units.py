"""Synchronize and verify the curated source trees used for releases."""

from __future__ import annotations

import argparse
import hashlib
import shutil
from pathlib import Path
from typing import Iterable, Sequence


ROOT = Path(__file__).resolve().parents[1]
MAPPINGS = {
    "dig-mcp-gateway": ("dig_mcp_gateway", "execution_audit"),
    "dig-security-code-mcp": ("security_code_mcp", "code_knowledge"),
    "dig-document-knowledge-mcp": ("document_knowledge_mcp", "knowledge"),
}

# None means the complete active package.  Curated sets prevent the frozen
# OpenAnt/code-graph and Knowledge Card/RAG pipelines from entering wheels.
RELEASE_FILES: dict[tuple[str, str], frozenset[str] | None] = {
    ("dig-mcp-gateway", "dig_mcp_gateway"): frozenset(
        {
            "__init__.py",
            "analysis_profiles.py",
            "document_preparation.py",
            "docker_runtime.py",
            "evidence.py",
            "gateway.py",
            "joern_worker.py",
            "profile_cli.py",
            "protocol.py",
            "recovery.py",
            "session.py",
            "version.py",
            "contracts/v1.0.json",
            "contracts/v1.1.json",
            "contracts/v1.2.json",
            "contracts/v1.3.json",
            "contracts/v1.4.json",
            "contracts/v1.5.json",
        }
    ),
    ("dig-mcp-gateway", "execution_audit"): None,
    ("dig-security-code-mcp", "security_code_mcp"): None,
    (
        "dig-security-code-mcp",
        "code_knowledge",
    ): frozenset(
        {
            "__init__.py",
            "git_runner.py",
            "joern.py",
            "joern_server.py",
            "provider.py",
            "security_contracts.py",
            "source_access.py",
            "joern_scripts/controlled_query.sc",
            "joern_scripts/controlled_server_query.sc",
        }
    ),
    ("dig-document-knowledge-mcp", "document_knowledge_mcp"): None,
    (
        "dig-document-knowledge-mcp",
        "knowledge",
    ): frozenset(
        {
            "__init__.py",
            "bm25.py",
            "configured_ingestion.py",
            "crawler.py",
            "document_cli.py",
            "document_sources.py",
            "document_contracts.py",
            "document_ingestion.py",
            "documents.py",
            "http_fetcher.py",
        }
    ),
}


def _files(
    root: Path,
    selected: frozenset[str] | None = None,
) -> dict[str, str]:
    result: dict[str, str] = {}
    if not root.is_dir():
        return result
    for path in sorted(root.rglob("*")):
        if not path.is_file() or "__pycache__" in path.parts or path.suffix == ".pyc":
            continue
        relative = path.relative_to(root).as_posix()
        if selected is not None and relative not in selected:
            continue
        result[relative] = hashlib.sha256(path.read_bytes()).hexdigest()
    return result


def _paths(unit: str, package: str) -> tuple[Path, Path]:
    source = (ROOT / "src" / package).resolve()
    target_root = (ROOT / "packages" / unit / "src").resolve()
    target = (target_root / package).resolve()
    if target_root not in target.parents:
        raise RuntimeError("release target escaped its unit source directory")
    return source, target


def _copy_curated(
    source: Path,
    target: Path,
    selected: frozenset[str],
) -> None:
    target.mkdir(parents=True, exist_ok=False)
    missing: list[str] = []
    for relative in sorted(selected):
        source_file = source / Path(relative)
        if not source_file.is_file():
            missing.append(relative)
            continue
        target_file = target / Path(relative)
        target_file.parent.mkdir(parents=True, exist_ok=True)
        shutil.copy2(source_file, target_file)
    if missing:
        raise RuntimeError(
            "curated release files are missing: {}".format(", ".join(missing))
        )


def sync(units: Iterable[str]) -> None:
    for unit in units:
        for package in MAPPINGS[unit]:
            source, target = _paths(unit, package)
            if target.exists():
                shutil.rmtree(target)
            selected = RELEASE_FILES[(unit, package)]
            if selected is None:
                shutil.copytree(
                    source,
                    target,
                    ignore=shutil.ignore_patterns("__pycache__", "*.pyc"),
                )
            else:
                _copy_curated(source, target, selected)
            print("{} <= {} ({})".format(
                target,
                source,
                "all active files" if selected is None else "{} curated files".format(len(selected)),
            ))


def check(units: Iterable[str]) -> None:
    drift: list[str] = []
    for unit in units:
        for package in MAPPINGS[unit]:
            source, target = _paths(unit, package)
            selected = RELEASE_FILES[(unit, package)]
            if _files(source, selected) != _files(target):
                drift.append("{}:{}".format(unit, package))
    if drift:
        raise SystemExit(
            "release source drift detected (run with --write): {}".format(
                ", ".join(drift)
            )
        )
    print("release source trees are current: {}".format(", ".join(units)))


def main(argv: Sequence[str] | None = None) -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("units", nargs="*", metavar="UNIT")
    parser.add_argument("--write", action="store_true")
    args = parser.parse_args(argv)
    unknown = sorted(set(args.units) - set(MAPPINGS))
    if unknown:
        parser.error("unknown release unit: {}".format(", ".join(unknown)))
    units = tuple(args.units) or tuple(MAPPINGS)
    sync(units) if args.write else check(units)


if __name__ == "__main__":
    main()
