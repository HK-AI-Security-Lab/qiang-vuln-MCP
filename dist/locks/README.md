# Locked MCP binary baselines

Each JSON file freezes one internally distributable wheel set by package version,
filename, byte size, and SHA-256. Wheel hashes are authoritative when the source
worktree is dirty. Later compatible releases must use a new package version and
must not overwrite the locked wheel filenames.

The 2026-08-05 baseline is:

- Gateway `1.3.0`
- Security Code MCP `1.0.1`
- Document Knowledge MCP `1.1.0`
- Tool/error/evidence wire protocol `1.0`

Verify one wheel with PowerShell:

```powershell
Get-FileHash -Algorithm SHA256 `
  dist\rollback\dig_document_knowledge_mcp-1.1.0-py3-none-any.whl
```

BM25 is released in Document Knowledge MCP `1.2.0`; its independent release
record is `document-knowledge-mcp-1.2.0.json`. The locked `1.1.0` wheel remains
the rollback baseline and was not overwritten.

Gateway `1.4.0` is recorded in `mcp-gateway-1.4.0.json`. It adds the
least-privilege Session-managed MCP subprocess environment boundary while
preserving wire protocol `1.0`; Gateway `1.3.0` remains in `dist/rollback/`.

Document Knowledge MCP `1.2.1` is recorded in `document-knowledge-mcp-1.2.1.json`. It preserves BM25 and wire protocol `1.0`, while refreshing manifest provenance when an unchanged local source is moved; `1.2.0` remains in `dist/rollback/`.
