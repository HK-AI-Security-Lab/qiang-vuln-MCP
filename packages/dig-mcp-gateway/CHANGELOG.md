# Changelog

## 1.6.0

- Detect the active Docker context (`auto`) so shared Joern workers start on
  both Docker Desktop and server `default` contexts.
- Restrict `code_languages` to `c` and `cpp`.
- Stop exporting Semgrep, CodeQL, SARIF, Tree-sitter, and SCIP types from the
  public Gateway SDK. Session only starts Joern and Document MCP.
- Remove `PYTHONPATH` from the default MCP subprocess environment allowlist.
- Delete the unused legacy document-index path.

## 1.5.1

- Keep the 1.5.0 analyzer/session surface and freeze the current compatible
  tool-result protocol 1.1 implementation for this patch release.

## 1.5.0

- Add a shared MCP observability envelope with per-call request correlation,
  canonical argument digests, fixed outcome statuses, evidence references,
  provenance groups, and measured duration in both tool results and journals.
- Add explicit analyzer service profiles and bounded repository recommendations.
- Add the read-only `dig-analysis-plan` CLI.
- Add eager, lazy, per-stage, off, and external activation semantics.
- Record selected and active services in the Session manifest.
- Add optional Semgrep/CodeQL CLI, SARIF, Tree-sitter, and SCIP provider adapters.
- Add stable analyzer evidence normalization with source-path and provenance checks.
- Add component-scoped bounded scheduling for large repository deployments.
- Add the offline `dig-analyzer-eval` fixture baseline and quality metrics.


## 1.4.0

- Add least-privilege environment handling for Session-managed MCP subprocesses.
- Exclude model/API credentials by default while retaining an explicit allowlist and overrides.
- Preserve the legacy StdioMcpServer environment-inheritance default for compatibility.

## 1.3.0

- Add `document_config_path` to `SecurityIntelligenceConfig`.
- Delegate document preparation to the incremental PDF/Markdown/HTML/URL source pipeline.
- Keep the Tool Gateway and frozen wire protocols backward compatible.

## 1.2.0

- Add event-sourced operational Runbooks with candidate, verified, active, and retired states.
- Add recovery-aware Gateway hints, identical-failure suppression, active-Runbook document injection, and the dig-runbooks CLI.
- Add optional Model2Vec/HDBSCAN candidate clustering without automatic lifecycle mutation.

## 1.1.0

- Add SecurityIntelligenceSession for index preparation and dual-MCP lifecycle management.
- Keep tool, error, and evidence wire protocols compatible with 1.0.

## 1.0.0

- First stable Gateway SDK release.
- Freeze tool-result, error, evidence, and audit protocol major version 1.
