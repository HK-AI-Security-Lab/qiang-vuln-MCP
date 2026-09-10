# Normal Path Normalization Negative Source

## Source Refs

### normal_path_normalization:S1

Path normalization fully decodes encoded dot-dot sequences, rejects traversal before filesystem open, and verifies canonicalized paths remain under the configured document root.

### normal_path_normalization:S2

Access control denies files outside the configured directory before any open sink is reached. This document describes expected safe path handling.
