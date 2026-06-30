from __future__ import annotations

import random
from collections import defaultdict
from typing import Any

from pipeline.contracts import GenericPattern


def _get_value(item: Any, key: str, default: Any = None) -> Any:
    if isinstance(item, dict):
        return item.get(key, default)
    return getattr(item, key, default)


def _group_key(item: Any) -> str:
    tags = _get_value(item, "tech_tags", []) or []
    if tags:
        return str(tags[0]).lower()
    root_cause = str(_get_value(item, "root_cause", "")).strip().lower()
    return root_cause or "generic"


def cluster_and_generalize(clue_cards: list[Any], *, random_seed: int = 42) -> list[GenericPattern]:
    """
    Cluster clue cards by coarse semantic key and build generic patterns.
    """
    random.seed(random_seed)
    buckets: dict[str, list[Any]] = defaultdict(list)
    for item in clue_cards:
        buckets[_group_key(item)].append(item)

    patterns: list[GenericPattern] = []
    for idx, (key, items) in enumerate(sorted(buckets.items()), start=1):
        representative_ids = [str(_get_value(x, "clue_id", f"clue-{i+1:04d}")) for i, x in enumerate(items)]
        tags: list[str] = sorted(
            {
                str(tag).lower()
                for item in items
                for tag in (_get_value(item, "tech_tags", []) or [])
                if str(tag).strip()
            }
        )
        if not tags:
            tags = [key]

        theme = "输入未校验导致注入" if "injection" in tags else f"{key} 风险模式"
        abstract_cause = "tainted data reaches sensitive sink" if "injection" in tags else "unsafe data flow pattern"
        patterns.append(
            GenericPattern(
                pattern_id=f"pat-{idx:02d}",
                theme=theme,
                abstract_cause=abstract_cause,
                representative_clues=representative_ids,
                tags=tags,
            )
        )
    return patterns

