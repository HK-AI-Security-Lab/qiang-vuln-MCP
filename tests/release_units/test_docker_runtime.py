from __future__ import annotations

import subprocess
from types import SimpleNamespace

from dig_mcp_gateway.docker_runtime import detect_docker_context, resolve_docker_context


def test_detect_docker_context_uses_current_cli_context(monkeypatch) -> None:
    monkeypatch.setattr(
        subprocess,
        "run",
        lambda *args, **kwargs: SimpleNamespace(returncode=0, stdout="desktop-linux\n"),
    )
    assert detect_docker_context() == "desktop-linux"


def test_detect_docker_context_falls_back_when_docker_is_missing(monkeypatch) -> None:
    def raise_missing(*args, **kwargs):
        raise FileNotFoundError("docker")

    monkeypatch.setattr(subprocess, "run", raise_missing)
    assert detect_docker_context() == "default"


def test_resolve_docker_context_keeps_explicit_names() -> None:
    assert resolve_docker_context("default") == "default"
    assert resolve_docker_context("desktop-linux") == "desktop-linux"


def test_resolve_docker_context_auto_detects(monkeypatch) -> None:
    monkeypatch.setattr(
        "dig_mcp_gateway.docker_runtime.detect_docker_context",
        lambda: "ci-default",
    )
    assert resolve_docker_context("auto") == "ci-default"
    assert resolve_docker_context("") == "ci-default"
    assert resolve_docker_context(None) == "ci-default"
