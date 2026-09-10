"""Incremental preparation of one hierarchical index from local files and URLs."""

from __future__ import annotations

import argparse
import json
import posixpath
import sys
from dataclasses import dataclass
from hashlib import sha256
from pathlib import Path
from typing import Any, Mapping, Sequence
from urllib.parse import urlsplit

from .crawler import canonicalize_url
from .document_contracts import CrawlPolicy
from .document_ingestion import DocumentKnowledgeIngestion
from .document_sources import (
    CrawlSettings,
    KnowledgeSourceConfig,
    LOCAL_PARSER_VERSION,
    discover_local_documents,
    load_knowledge_source_config,
    load_local_document,
)
from .documents import HierarchicalDocumentIndex, parse_document
from .http_fetcher import BoundedHttpFetcher


@dataclass(frozen=True)
class ConfiguredIndexResult:
    index_path: Path
    manifest_path: Path
    reused: bool
    source_identity: str


def _stable_hash(value: Any) -> str:
    return sha256(
        json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode(
            "utf-8"
        )
    ).hexdigest()


def _default_prefix(url: str) -> str:
    path = urlsplit(url).path or "/"
    if path.endswith("/"):
        return path
    parent = posixpath.dirname(path)
    return (parent.rstrip("/") + "/") if parent else "/"


def prepare_knowledge_sources(
    config: KnowledgeSourceConfig,
    *,
    output_root: str | Path,
    refresh: bool = False,
    fetcher: Any = None,
    extra_documents: Sequence[tuple[str, str, Mapping[str, Any]]] = (),
    manifest_metadata: Mapping[str, Any] | None = None,
    identity_namespaced: bool = False,
    cache_dir: str | Path | None = None,
) -> ConfiguredIndexResult:
    """Prepare or reuse an index; unchanged local parsing is content-addressed."""

    local_documents = discover_local_documents(config.paths)
    local_identity = [
        {
            "source_uri": document.source_uri,
            "content_hash": sha256(document.path.read_bytes()).hexdigest(),
        }
        for document in local_documents
    ]
    canonical_urls: list[str] = []
    for raw in config.urls:
        canonical = canonicalize_url(raw)
        if canonical is None:
            raise ValueError("document URL must be canonical HTTP(S) without credentials")
        canonical_urls.append(canonical)
    extra_identity = [
        {
            "source_uri": source_uri,
            "content_hash": sha256(text.encode("utf-8")).hexdigest(),
            "metadata": dict(metadata),
        }
        for source_uri, text, metadata in extra_documents
    ]
    source_identity = _stable_hash(
        {
            "local": local_identity,
            "local_parser_version": LOCAL_PARSER_VERSION,
            "urls": sorted(canonical_urls),
            "extra_documents": extra_identity,
            "crawl": config.crawl.to_dict(),
        }
    )
    base = Path(output_root).resolve()
    root = base / ("docs_" + source_identity) if identity_namespaced else base
    index_path = root / "documents" / "index.json"
    manifest_path = root / "documents" / "manifest.json"
    if index_path.is_file() and manifest_path.is_file() and not refresh:
        current = json.loads(manifest_path.read_text(encoding="utf-8"))
        if current.get("source_identity") == source_identity:
            HierarchicalDocumentIndex.read(index_path)
            # A file move must not invalidate a content-addressed index, but the
            # audit manifest must still point at the file location used by this
            # run. Preserve parser/cache details from the previous build while
            # refreshing location-only provenance.
            previous_sources = {
                (item.get("source_uri"), item.get("content_hash")): item
                for item in current.get("local_sources", ())
                if isinstance(item, dict)
            }
            refreshed_sources = []
            for document, identity in zip(local_documents, local_identity):
                previous = previous_sources.get(
                    (identity["source_uri"], identity["content_hash"]), {}
                )
                refreshed_sources.append(
                    {
                        **previous,
                        "source_uri": identity["source_uri"],
                        "path": str(document.path),
                        "content_hash": identity["content_hash"],
                    }
                )
            refreshed_config_path = str(config.config_path) if config.config_path else ""
            if (
                current.get("local_sources") != refreshed_sources
                or current.get("source_config_path", "") != refreshed_config_path
            ):
                current["local_sources"] = refreshed_sources
                current["source_config_path"] = refreshed_config_path
                manifest_path.write_text(
                    json.dumps(current, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
                    encoding="utf-8",
                )
            return ConfiguredIndexResult(index_path, manifest_path, True, source_identity)

    sections = []
    for source_uri, text, metadata in extra_documents:
        sections.extend(
            parse_document(
                text,
                source_uri=source_uri,
                format="markdown",
                metadata=metadata,
            )
        )
    local_sources: list[dict[str, Any]] = []
    parsed_cache = Path(cache_dir) if cache_dir is not None else base / "cache" / "local-sections"
    for document in local_documents:
        loaded = load_local_document(document, cache_dir=parsed_cache)
        sections.extend(loaded.sections)
        local_sources.append(
            {
                "source_uri": document.source_uri,
                "path": str(document.path),
                "content_hash": loaded.content_hash,
                "cache_reused": loaded.cache_reused,
                "section_count": len(loaded.sections),
            }
        )

    grouped: dict[str, list[str]] = {}
    for url in canonical_urls:
        grouped.setdefault(str(urlsplit(url).hostname), []).append(url)
    failures: list[Mapping[str, Any]] = []
    skipped_unchanged: list[str] = []
    web_manifests: list[str] = []
    for host, seeds in sorted(grouped.items()):
        ports = tuple(
            sorted(
                {
                    parsed.port
                    for parsed in (urlsplit(seed) for seed in seeds)
                    if parsed.port is not None
                }
            )
        )
        policy = CrawlPolicy(
            allowed_host=host,
            allowed_path_prefixes=tuple(sorted({_default_prefix(seed) for seed in seeds})),
            max_depth=config.crawl.max_depth,
            max_pages=config.crawl.max_pages,
            max_response_bytes=config.crawl.max_response_bytes,
            fetch_timeout_seconds=config.crawl.fetch_timeout_seconds,
            robots_policy=config.crawl.robots_policy,
            allow_ports=ports,
        )
        web_identity = _stable_hash(
            {"host": host, "seeds": sorted(seeds), "crawl": config.crawl.to_dict()}
        )[:16]
        web_root = base / "cache" / "web" / web_identity
        cached_web_index = web_root / "documents" / "index.json"
        cached_web_manifest = web_root / "documents" / "manifest.json"
        if not refresh and cached_web_index.is_file() and cached_web_manifest.is_file():
            sections.extend(HierarchicalDocumentIndex.read(cached_web_index).sections)
            web_manifests.append(str(cached_web_manifest))
            continue
        ingestion = DocumentKnowledgeIngestion(
            policy=policy,
            fetcher=fetcher or BoundedHttpFetcher(),
            output_dir=web_root,
        ).run(seeds)
        sections.extend(ingestion.index.sections)
        failures.extend(ingestion.crawl_result.failures)
        skipped_unchanged.extend(ingestion.crawl_result.skipped_unchanged)
        web_manifests.append(str(ingestion.manifest_path))

    unique = {section.section_id: section for section in sections}
    if not unique:
        raise ValueError("document sources produced no indexable sections")
    index = HierarchicalDocumentIndex(unique.values())
    index.write(index_path)
    manifest = {
        "schema_version": "1.0",
        "status": "active",
        "mode": "configured_document_sources",
        "legacy_card_pipeline": "disabled",
        "source_identity": source_identity,
        "source_config_path": str(config.config_path) if config.config_path else "",
        "local_sources": local_sources,
        "input_urls": sorted(canonical_urls),
        "web_manifests": web_manifests,
        "failures": failures,
        "skipped_unchanged": list(skipped_unchanged),
        "index_path": str(index_path),
        "index_hash": sha256(index_path.read_bytes()).hexdigest(),
        "document_count": len({section.document_id for section in index.sections}),
        "section_count": len(index.sections),
        **dict(manifest_metadata or {}),
    }
    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(
        json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2) + "\n",
        encoding="utf-8",
    )
    return ConfiguredIndexResult(index_path, manifest_path, False, source_identity)


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        description="Build an incremental PDF/Markdown/HTML/URL knowledge index."
    )
    source = parser.add_mutually_exclusive_group(required=True)
    source.add_argument("--config", type=Path)
    source.add_argument("--source-root", type=Path)
    source.add_argument("--seed-url", action="append", default=[])
    parser.add_argument("--output-root", type=Path)
    parser.add_argument("--max-depth", type=int, default=2)
    parser.add_argument("--max-pages", type=int, default=100)
    parser.add_argument("--max-response-bytes", type=int, default=1_000_000)
    parser.add_argument("--fetch-timeout-seconds", type=float, default=10.0)
    parser.add_argument(
        "--robots-policy",
        choices=("allow_all", "require_allow", "deny_all"),
        default="allow_all",
    )
    parser.add_argument("--refresh", action="store_true")
    return parser


def main(argv: Sequence[str] | None = None) -> None:
    if hasattr(sys.stdout, "reconfigure"):
        sys.stdout.reconfigure(encoding="utf-8")
    args = _parser().parse_args(argv)
    if args.config is not None:
        config = load_knowledge_source_config(args.config)
    else:
        config = KnowledgeSourceConfig(
            paths=(args.source_root,) if args.source_root is not None else (),
            urls=tuple(args.seed_url),
            crawl=CrawlSettings(
                max_depth=args.max_depth,
                max_pages=args.max_pages,
                max_response_bytes=args.max_response_bytes,
                fetch_timeout_seconds=args.fetch_timeout_seconds,
                robots_policy=args.robots_policy,
            ),
        )
    selected_output = args.output_root or config.output_root
    if selected_output is None:
        raise SystemExit("--output-root is required unless config.output_root is set")
    result = prepare_knowledge_sources(
        config,
        output_root=selected_output,
        refresh=args.refresh,
    )
    manifest = json.loads(result.manifest_path.read_text(encoding="utf-8"))
    print(
        json.dumps(
            {**manifest, "manifest_path": str(result.manifest_path), "reused": result.reused},
            ensure_ascii=False,
            sort_keys=True,
            indent=2,
        )
    )


__all__ = ["ConfiguredIndexResult", "main", "prepare_knowledge_sources"]


if __name__ == "__main__":
    main()
