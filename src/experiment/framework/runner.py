"""Deterministic scheduling for condition × task × repeat experiment grids."""

from __future__ import annotations

from typing import Any, Callable, Mapping, Sequence

from .conditions import CONDITIONS, Condition
from .contracts import validate_trace


class ExperimentRunner:
    """Run a supplied task executor in stable, auditable grid order."""

    def __init__(
        self,
        *,
        run_case: Callable[[Condition, str, int], Mapping[str, Any]],
        conditions: Sequence[Condition] = CONDITIONS,
    ) -> None:
        if not callable(run_case):
            raise TypeError("run_case must be callable")
        self._run_case = run_case
        self._conditions = tuple(sorted(conditions, key=lambda item: item.condition_id))
        if not self._conditions:
            raise ValueError("at least one condition is required")

    def run(self, task_ids: Sequence[str], *, repeats: int = 1) -> list[dict[str, Any]]:
        if not isinstance(repeats, int) or isinstance(repeats, bool) or repeats < 1:
            raise ValueError("repeats must be a positive integer")
        ordered_task_ids = tuple(sorted(str(task_id) for task_id in task_ids))
        if any(not task_id for task_id in ordered_task_ids):
            raise ValueError("task ids must be non-empty strings")
        if len(set(ordered_task_ids)) != len(ordered_task_ids):
            raise ValueError("task ids must be unique")
        traces: list[dict[str, Any]] = []
        for condition in self._conditions:
            for task_id in ordered_task_ids:
                for repeat in range(repeats):
                    trace = dict(self._run_case(condition, task_id, repeat))
                    errors = validate_trace(trace)
                    if errors:
                        raise ValueError(
                            "run_case returned an invalid trace for {} / {}: {}".format(
                                condition.condition_id, task_id, "; ".join(errors)
                            )
                        )
                    if (
                        trace["condition_id"] != condition.condition_id
                        or trace["task_id"] != task_id
                        or trace["repeat"] != repeat
                    ):
                        raise ValueError("run_case returned a trace for the wrong grid cell")
                    traces.append(trace)
        return traces
