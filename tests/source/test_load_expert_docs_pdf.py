from __future__ import annotations

from pathlib import Path

import pytest

from tests.helpers import assert_has_keys, pick_kwargs, require_attr


def test_load_expert_docs_accepts_pdf_file(tmp_path: Path) -> None:
    pypdf = pytest.importorskip("pypdf")
    writer = pypdf.PdfWriter()
    writer.add_blank_page(width=72, height=72)

    pdf_path = tmp_path / "expert.pdf"
    with pdf_path.open("wb") as fp:
        writer.write(fp)

    load_fn = require_attr("source.load_expert_docs", "load_expert_docs")
    kwargs = pick_kwargs(load_fn, {"docs_path": pdf_path, "path": pdf_path})
    rows = load_fn(**kwargs)

    assert isinstance(rows, list)
    assert len(rows) == 1
    assert_has_keys(rows[0], ["doc_id", "title", "path", "content"])
    title = getattr(rows[0], "title", "")
    assert title.lower().startswith("expert")

