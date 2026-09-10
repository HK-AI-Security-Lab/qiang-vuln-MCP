"""Build one CodeGraph source slice without writing to the target checkout."""

from __future__ import annotations

import argparse
import json
import sys
from hashlib import sha256
from pathlib import Path
from typing import Any, Mapping, Sequence

ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

from code_knowledge.legacy import (
    GitCommandRunner,
    ReadOnlyCheckoutError,
    SubprocessGitCommandRunner,
    read_source_file,
    validate_and_index_readonly_checkout,
)


_SOURCE_SUFFIXES = {".c", ".cc", ".cpp", ".cxx", ".h", ".hh", ".hpp"}


def _git_output(
    command_runner: GitCommandRunner, command: tuple[str, ...], repository: Path
) -> str:
    try:
        output = command_runner.run(command, repository)
    except Exception as exc:
        raise ReadOnlyCheckoutError("git metadata query failed: {}".format(exc)) from exc
    if not isinstance(output, str):
        raise ReadOnlyCheckoutError("git metadata query must return text")
    return output.strip()


def _checkout_state(command_runner: GitCommandRunner, repository: Path) -> dict[str, str]:
    return {
        "head": _git_output(command_runner, ("git", "rev-parse", "HEAD"), repository),
        "status": _git_output(command_runner, ("git", "status", "--porcelain"), repository),
    }


def build_source_slice_analyzer_output(repository: Path) -> dict[str, Any]:
    """Derive one valid analyzer function only from a confined visible source line."""
    root = Path(repository).resolve(strict=True)
    for candidate in sorted(root.rglob("*"), key=lambda item: item.as_posix()):
        try:
            relative = candidate.relative_to(root)
        except ValueError:
            continue
        if relative.parts and relative.parts[0] == ".git":
            continue
        if candidate.suffix.lower() not in _SOURCE_SUFFIXES or not candidate.is_file():
            continue
        source = read_source_file(root, relative.as_posix())
        for line_number, line in enumerate(source.splitlines(), start=1):
            if line.strip():
                identifier = sha256(
                    "{}:{}".format(relative.as_posix(), line_number).encode("utf-8")
                ).hexdigest()[:16]
                return {
                    "provider_version": "source-slice-smoke-v1",
                    "functions": [
                        {
                            "id": "source-slice-{}".format(identifier),
                            "name": "source_slice",
                            "signature": "source_slice()",
                            "file_path": relative.as_posix(),
                            "start_line": line_number,
                            "end_line": line_number,
                            "source": line,
                            "is_entry_point": True,
                        }
                    ],
                }
    raise ValueError("no non-empty C/C++ source line found under repository")


def run_smoke(
    *,
    repo_path: Path,
    expected_commit: str,
    output_dir: Path,
    command_runner: GitCommandRunner | None = None,
) -> dict[str, Any]:
    """Validate, index, and prove that the target checkout stayed unchanged."""
    repository = Path(repo_path).resolve(strict=True)
    git = command_runner or SubprocessGitCommandRunner()
    before = _checkout_state(git, repository)
    if before["head"] != expected_commit:
        raise ReadOnlyCheckoutError("checkout commit does not match expected commit")
    if before["status"]:
        raise ReadOnlyCheckoutError("checkout must be clean before smoke indexing")

    result = None
    after: dict[str, str] | None = None
    try:
        result = validate_and_index_readonly_checkout(
            repo_path=repository,
            expected_commit=expected_commit,
            output_root=Path(output_dir),
            analyzer_output=build_source_slice_analyzer_output(repository),
            command_runner=git,
        )
    finally:
        after = _checkout_state(git, repository)

    if after != before:
        raise ReadOnlyCheckoutError("checkout HEAD or status changed during smoke indexing")
    if result is None:
        raise ReadOnlyCheckoutError("smoke indexing did not produce a CodeGraph")
    return {
        "repo_path": str(repository),
        "source_commit": result.source_commit,
        "artifact_hash": result.artifact_hash,
        "manifest": dict(result.manifest),
        "before": before,
        "after": after,
    }


def parse_cli_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--repo-path", type=Path, required=True)
    parser.add_argument("--expected-commit", required=True)
    parser.add_argument("--output-dir", type=Path, required=True)
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> None:
    args = parse_cli_args(argv)
    print(
        json.dumps(
            run_smoke(
                repo_path=args.repo_path,
                expected_commit=args.expected_commit,
                output_dir=args.output_dir,
            ),
            ensure_ascii=False,
            sort_keys=True,
        )
    )


if __name__ == "__main__":
    main()
