from __future__ import annotations

import inspect

from tests.helpers import assert_has_keys, pick_kwargs, require_attr


def _sample_clues() -> list[dict]:
    return [
        {
            "clue_id": "clue-1",
            "fragment_id": "frag-1",
            "weak_signal": "user input reaches query",
            "root_cause": "missing validation",
            "trigger": "request parameter",
            "fix_hint": "validate before sink",
            "tech_tags": ["injection", "validation"],
        },
        {
            "clue_id": "clue-2",
            "fragment_id": "frag-2",
            "weak_signal": "query built by string concat",
            "root_cause": "unsafe SQL construction",
            "trigger": "query template from input",
            "fix_hint": "parameterized query",
            "tech_tags": ["injection", "sql"],
        },
    ]


def test_cluster_and_generalize_outputs_generic_patterns() -> None:
    cluster_fn = require_attr("fragment.pattern_clusterer", "cluster_and_generalize")
    kwargs = pick_kwargs(
        cluster_fn,
        {"clue_cards": _sample_clues(), "clues": _sample_clues(), "items": _sample_clues()},
    )
    rows = cluster_fn(**kwargs)

    assert isinstance(rows, list)
    assert rows, "Expected at least one generic pattern."
    assert_has_keys(rows[0], ["pattern_id", "theme", "abstract_cause", "representative_clues", "tags"])


def test_cluster_and_generalize_supports_deterministic_seed() -> None:
    cluster_fn = require_attr("fragment.pattern_clusterer", "cluster_and_generalize")
    sig = inspect.signature(cluster_fn)
    assert "random_seed" in sig.parameters, "cluster_and_generalize should accept random_seed for stable output."
