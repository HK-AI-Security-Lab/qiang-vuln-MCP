from __future__ import annotations

from pathlib import Path

from tests.helpers import assert_has_keys, pick_kwargs, require_attr


def test_load_expert_docs_parses_markdown(tmp_path: Path) -> None:
    docs_dir = tmp_path / "expert_docs"
    docs_dir.mkdir(parents=True, exist_ok=True)
    (docs_dir / "secure.md").write_text(
        "# Secure Guide\n\nAll external input must be validated.\n", encoding="utf-8"
    )

    load_fn = require_attr("source.load_expert_docs", "load_expert_docs")
    kwargs = pick_kwargs(load_fn, {"docs_path": docs_dir, "path": docs_dir})
    rows = load_fn(**kwargs)

    assert rows, "Expected non-empty docs list."
    first = rows[0]
    assert_has_keys(first, ["doc_id", "title", "path", "content"])


def test_load_expert_docs_handles_non_markdown_files(tmp_path: Path) -> None:
    docs_dir = tmp_path / "expert_docs"
    docs_dir.mkdir(parents=True, exist_ok=True)
    (docs_dir / "ignore.txt").write_text("plain text", encoding="utf-8")
    (docs_dir / "secure.md").write_text("# Title\nBody", encoding="utf-8")

    load_fn = require_attr("source.load_expert_docs", "load_expert_docs")
    kwargs = pick_kwargs(load_fn, {"docs_path": docs_dir, "path": docs_dir})
    rows = load_fn(**kwargs)

    assert len(rows) >= 1


def test_load_expert_docs_empty_directory_returns_list(tmp_path: Path) -> None:
    docs_dir = tmp_path / "expert_docs"
    docs_dir.mkdir(parents=True, exist_ok=True)

    load_fn = require_attr("source.load_expert_docs", "load_expert_docs")
    kwargs = pick_kwargs(load_fn, {"docs_path": docs_dir, "path": docs_dir})
    rows = load_fn(**kwargs)

    assert isinstance(rows, list)
