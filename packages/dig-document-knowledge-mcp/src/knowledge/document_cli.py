"""Default knowledge ingestion CLI for local files or controlled web snapshots."""

from __future__ import annotations

import argparse
import json
import posixpath
from hashlib import sha256
from pathlib import Path
from typing import Sequence
from urllib.parse import urlsplit

from .document_contracts import CrawlPolicy
from .document_ingestion import DocumentKnowledgeIngestion
from .documents import HierarchicalDocumentIndex
from .http_fetcher import BoundedHttpFetcher


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Build the active hierarchical document index; legacy card extraction is not used."
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--source-root", type=Path)
    source.add_argument("--seed-url", action="append", default=[])
    parser.add_argument("--output-root", type=Path, required=True)
    parser.add_argument("--allowed-host")
    parser.add_argument("--allowed-path-prefix", action="append", default=[])
    parser.add_argument("--max-depth", type=int, default=2)
    parser.add_argument("--max-pages", type=int, default=100)
    parser.add_argument("--max-response-bytes", type=int, default=1_000_000)
    parser.add_argument("--fetch-timeout-seconds", type=float, default=10.0)
    return parser


def _default_prefix(seed_url: str) -> str:
    path = urlsplit(seed_url).path or "/"
    if path.endswith("/"):
        return path
    parent = posixpath.dirname(path)
    return (parent.rstrip("/") + "/") if parent else "/"


def _local_index(source_root: Path, output_root: Path) -> dict[str, object]:
    root = source_root.resolve(strict=True)
    paths = sorted(root.rglob("*.md")) + sorted(root.rglob("*.markdown"))
    paths += sorted(root.rglob("*.html")) + sorted(root.rglob("*.htm"))
    index = HierarchicalDocumentIndex.from_paths(paths, source_root=root)
    index_path = output_root / "documents" / "index.json"
    index.write(index_path)
    manifest = {
        "schema_version": "1.0",
        "status": "active",
        "mode": "local_files",
        "legacy_card_pipeline": "disabled",
        "index_path": index_path.relative_to(output_root).as_posix(),
        "index_hash": sha256(index_path.read_bytes()).hexdigest(),
        "document_count": len({section.document_id for section in index.sections}),
        "section_count": len(index.sections),
    }
    manifest_path = output_root / "documents" / "manifest.json"
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
        encoding="utf-8",
    )
    return {**manifest, "manifest_path": str(manifest_path)}


def _legacy_main(argv: Sequence[str] | None = None) -> None:
    args = _parser().parse_args(argv)
    output_root = args.output_root.resolve()
    output_root.mkdir(parents=True, exist_ok=True)
    if args.source_root is not None:
        result = _local_index(args.source_root, output_root)
    else:
        seeds = list(args.seed_url)
        host = args.allowed_host or urlsplit(seeds[0]).hostname
        if not host:
            raise SystemExit("--allowed-host is required for an invalid or hostless seed URL")
        prefixes = tuple(args.allowed_path_prefix or [_default_prefix(seeds[0])])
        policy = CrawlPolicy(
            allowed_host=host,
            allowed_path_prefixes=prefixes,
            max_depth=args.max_depth,
            max_pages=args.max_pages,
            max_response_bytes=args.max_response_bytes,
            fetch_timeout_seconds=args.fetch_timeout_seconds,
        )
        ingestion = DocumentKnowledgeIngestion(
            policy=policy,
            fetcher=BoundedHttpFetcher(),
            output_dir=output_root,
        ).run(seeds)
        manifest = json.loads(ingestion.manifest_path.read_text(encoding="utf-8"))
        result = {
            **manifest,
            "manifest_path": str(ingestion.manifest_path),
            "failures": ingestion.crawl_result.failures,
        }
    print(json.dumps(result, ensure_ascii=False, sort_keys=True, indent=2))


def main(argv: Sequence[str] | None = None) -> None:
    """Compatibility entrypoint for the unified incremental source CLI."""

    from .configured_ingestion import main as configured_main

    configured_main(argv)


if __name__ == "__main__":
    main()

