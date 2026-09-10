"""Detect the Docker CLI context so Joern workers start on laptops and servers."""

from __future__ import annotations

import subprocess


def detect_docker_context() -> str:
    """Return the active Docker context, or ``default`` if Docker is unavailable."""

    try:
        completed = subprocess.run(
            ("docker", "context", "show"),
            check=False,
            capture_output=True,
            text=True,
            encoding="utf-8",
            errors="replace",
            timeout=5,
        )
    except (OSError, subprocess.TimeoutExpired):
        return "default"
    line = completed.stdout.strip().splitlines()
    name = line[0].strip() if line else ""
    if completed.returncode == 0 and name:
        return name
    return "default"


def resolve_docker_context(value: str | None = None) -> str:
    """Use an explicit context, or detect the current one when value is empty/auto."""

    text = "" if value is None else str(value).strip()
    if text and text.casefold() != "auto":
        if len(text) > 128:
            raise ValueError("docker_context is invalid")
        return text
    return detect_docker_context()
