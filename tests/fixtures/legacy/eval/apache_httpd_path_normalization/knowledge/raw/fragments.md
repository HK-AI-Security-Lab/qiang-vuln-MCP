# Raw public knowledge fragments for G1 (agent-visible)
# Advisory identifiers and CVE-bearing URLs are excluded from this file.
# Full provenance URLs live in knowledge/structured/provenance.json (evaluator-side).

## Fragment R1 — encoded traversal bypass pattern
knowledge_id: raw-r1-encoded-dot-bypass
source_label: public-technical-analysis-2021-10
content_hash_seed: raw-r1-encoded-dot-bypass
applicable_versions: ["2.4.49"]
preconditions:
  - Alias-like mapping is enabled
  - files outside configured directories are not denied by default access control
invalid_when:
  - encoded dots are fully decoded before traversal rejection
text: |
  Path normalization that checks for literal ".." before fully decoding
  URL-encoded dots can miss sequences such as ".%2e/". The encoded second
  dot may survive as "%2e" and bypass traversal rejection, allowing Alias-like
  mapping to escape the configured directory when filesystem access outside
  that directory is not denied.

## Fragment R2 — incomplete remediation against double encoding
knowledge_id: raw-r2-incomplete-double-encoding
source_label: apache-httpd-changes-2.4.51
content_hash_seed: raw-r2-incomplete-double-encoding
applicable_versions: ["2.4.50"]
preconditions:
  - Alias-like mapping is enabled
  - files outside configured directories are not denied by default access control
invalid_when:
  - multi-encoded dots are normalized before filesystem open
text: |
  A partial remediation that only blocks simple single-encoded dot sequences
  can still fail on double-encoded traversal payloads such as "%%32%65".
  Treat such a state as incomplete remediation rather than a complete fix.

## Fragment R3 — complete second-dot normalization
knowledge_id: raw-r3-complete-second-dot
source_label: httpd-commit-e150697
commit: e150697086e70c552b2588f369f2d17815cb1782
content_hash_seed: raw-r3-complete-second-dot
applicable_versions: ["2.4.51"]
preconditions: []
invalid_when:
  - residual encoded dots remain after normalization
text: |
  When AP_NORMALIZE_DECODE_UNRESERVED normalizes the second encoded dot,
  residual "%2e" should not remain. Traversal rejection before filesystem open
  and canonical containment under the configured root are opposing evidence
  against a high-confidence path-escape claim.
