# dig-document-knowledge-mcp

Three bounded tools for hierarchical PDF/HTML/Markdown/URL knowledge: search
previews, read parent sections, and inspect document outlines. PDF and source
configuration are handled offline; the MCP remains a read-only index service.

Version 1.3.0 ranks coarse sections with deterministic Okapi BM25. English
identifiers and Chinese unigram/bigram terms are supported. Each search row
includes the BM25, exact-phrase, and soft-version score components for audit.
The stored index schema and MCP tool protocol remain compatible with 1.1.0.

```powershell
dig-document-index --config configs\knowledge-sources.yaml
```

The YAML can list local files, recursively scanned folders, and URL seeds.
Unchanged indexes and local parse caches are reused; pass `--refresh` only when
URL snapshots should be revalidated.

```powershell
dig-document-knowledge-mcp --index <DOCUMENT_INDEX> --run-id <RUN>
```

Requires `dig-mcp-gateway` protocol major 1.

