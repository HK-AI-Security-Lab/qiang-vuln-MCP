from __future__ import annotations

from pathlib import Path

from pipeline.contracts import ExpertDocument


_DOC_EXTENSIONS = {".md", ".markdown", ".pdf"}


def _iter_doc_files(path: Path) -> list[Path]:
    if path.is_file():
        return [path] if path.suffix.lower() in _DOC_EXTENSIONS else []
    if not path.is_dir():
        return []
    return sorted(p for p in path.rglob("*") if p.is_file() and p.suffix.lower() in _DOC_EXTENSIONS)


def _read_pdf_text(file_path: Path) -> str:
    try:
        from pypdf import PdfReader
    except ModuleNotFoundError as exc:  # pragma: no cover - import guard for runtime environment
        raise RuntimeError("PDF support requires pypdf. Install with: python -m pip install pypdf") from exc

    reader = PdfReader(str(file_path))
    pages: list[str] = []
    for page in reader.pages:
        page_text = page.extract_text() or ""
        if page_text.strip():
            pages.append(page_text.strip())
    return "\n\n".join(pages)


def _read_doc_content(file_path: Path) -> str:
    if file_path.suffix.lower() == ".pdf":
        return _read_pdf_text(file_path)
    return file_path.read_text(encoding="utf-8", errors="ignore")


def _extract_title(content: str, file_path: Path) -> str:
    for line in content.splitlines():
        stripped = line.strip()
        if stripped.startswith("#"):
            return stripped.lstrip("#").strip() or file_path.stem
    return file_path.stem


def load_expert_docs(docs_path: str | Path) -> list[ExpertDocument]:
    path = Path(docs_path)
    if not path.exists():
        raise FileNotFoundError(f"Expert docs input path does not exist: {path}")

    files = _iter_doc_files(path)
    if not files:
        return []

    docs: list[ExpertDocument] = []
    for index, file_path in enumerate(files, start=1):
        content = _read_doc_content(file_path)
        title = _extract_title(content, file_path)
        docs.append(
            ExpertDocument(
                doc_id=f"doc-{index:04d}",
                title=title,
                path=str(file_path),
                content=content,
            )
        )
    return docs

