from __future__ import annotations

import tomllib
from pathlib import Path

import pytest

from build_release_units import ROOT, build


def test_release_build_refuses_to_overwrite_same_version_wheel(
    tmp_path: Path,
) -> None:
    version = tomllib.loads(
        (ROOT / "packages" / "dig-mcp-gateway" / "pyproject.toml").read_text(encoding="utf-8")
    )["project"]["version"]
    existing = tmp_path / f"dig_mcp_gateway-{version}-py3-none-any.whl"
    existing.write_bytes(b"locked")

    with pytest.raises(RuntimeError, match="refusing to overwrite released wheel"):
        build(tmp_path, ("dig-mcp-gateway",))

    assert existing.read_bytes() == b"locked"
