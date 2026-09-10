# Changelog

## 1.3.0

- Emit the shared observability envelope for every Document MCP result,
  including evidence/provenance correlation and measured duration.

## 1.2.1

- Refresh local-file provenance paths when a content-addressed index is reused after a file move.
- Keep the existing parsed index and evidence identifiers unchanged.

## 1.2.0

- Replace token-overlap ranking with deterministic Okapi BM25.
- Add English identifier and Chinese unigram/bigram tokenization.
- Keep heading, exact-phrase, and soft version bonuses.
- Return auditable ranking components without changing the MCP tool protocol.

## 1.1.0

- Add text-PDF extraction with page markers, source hashes, and coarse heading recovery.
- Add one YAML source config for PDF, Markdown, HTML, folders, and controlled URLs.
- Add complete-index, per-local-file, and explicit-refresh URL cache behavior.
- Keep the three-tool MCP and evidence protocol backward compatible.

## 1.0.1

- Exclude the frozen Knowledge Card/RAG pipeline from the release wheel.
- Split active crawler contracts into the hierarchical-document release surface.

## 1.0.0

- First stable release of the three-tool Document Knowledge MCP surface.
- Freeze hierarchical document evidence schema major version 1.

