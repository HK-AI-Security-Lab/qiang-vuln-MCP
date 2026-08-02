from __future__ import annotations

from pathlib import Path


def test_mcp_extras_pin_the_same_python310_gated_dependency() -> None:
    pyproject = (Path(__file__).parents[2] / "pyproject.toml").read_text(encoding="utf-8")
    dependency = "mcp==1.28.1; python_version >= '3.10'"

    assert 'mcp = ["{}"]'.format(dependency) in pyproject
    assert '"{}"'.format(dependency) in pyproject.split("dev = [", 1)[1].split("]", 1)[0]
