from __future__ import annotations

from tests.helpers import require_attr


def test_contracts_module_exposes_backward_compat_reader() -> None:
    # Stage-5 requirement: old schema should still be readable.
    reader = require_attr("pipeline.contracts", "load_legacy_record")
    assert callable(reader)


def test_contracts_module_exposes_version_marker() -> None:
    version = require_attr("pipeline.contracts", "SCHEMA_VERSION")
    assert isinstance(version, str)
    assert version
