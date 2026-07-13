#!/usr/bin/env python3
"""CLI entry for Apache httpd path-normalization knowledge experiment."""

from __future__ import annotations

import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SRC_ROOT = ROOT / "src"
if str(SRC_ROOT) not in sys.path:
    sys.path.insert(0, str(SRC_ROOT))

try:
    sys.stdout.reconfigure(encoding="utf-8", errors="replace")  # type: ignore[attr-defined]
except (AttributeError, ValueError):
    pass

from experiment.apache_path_norm.runner import main


if __name__ == "__main__":
    raise SystemExit(main())
