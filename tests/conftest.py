from __future__ import annotations

import sys
from pathlib import Path

import pytest


PROJECT_ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = PROJECT_ROOT / "src"

if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))


@pytest.fixture
def sample_fragment() -> dict:
    return {
        "fragment_id": "frag-0001",
        "source_type": "commit_diff",
        "source_ref": "repo#abc123",
        "text": "user input reaches SQL query builder without validation",
        "created_at": "2026-06-29T00:00:00Z",
    }


@pytest.fixture
def sample_doc() -> dict:
    return {
        "doc_id": "doc-001",
        "title": "Secure Coding Guide",
        "path": "tests/fixtures/legacy/input/expert_docs/secure.md",
        "content": (
            "# Input Validation\n"
            "All external input must be validated before sink.\n\n"
            "## SQL Injection Case\n"
            "String concat used for SQL query caused injection.\n"
        ),
    }

