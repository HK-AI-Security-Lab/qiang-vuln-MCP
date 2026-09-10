"""Read-only Git command boundary used by the active Joern provider."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Protocol, Sequence, runtime_checkable


class GitMetadataError(RuntimeError):
    """A read-only Git metadata query failed."""


@runtime_checkable
class GitCommandRunner(Protocol):
    def run(self, command: Sequence[str], cwd: Path) -> str:
        """Run a Git command in cwd and return stdout."""


class SubprocessGitCommandRunner:
    def run(self, command: Sequence[str], cwd: Path) -> str:
        try:
            completed = subprocess.run(
                list(command),
                cwd=str(cwd),
                check=False,
                capture_output=True,
                text=True,
            )
        except OSError as exc:
            raise GitMetadataError(
                "git metadata query failed: {}".format(exc)
            ) from exc
        if completed.returncode:
            detail = completed.stderr.strip() or "exit {}".format(completed.returncode)
            raise GitMetadataError(
                "git metadata query failed: {}".format(detail)
            )
        return completed.stdout
