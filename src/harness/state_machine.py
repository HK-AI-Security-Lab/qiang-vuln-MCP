"""The Harness' sole phase transition authority."""

from __future__ import annotations

from dataclasses import replace

from .contracts import AgentState, Phase


class InvalidPhaseTransition(ValueError):
    """Raised for every transition outside the fixed normal path."""


class PhaseMachine:
    _NEXT = {
        Phase.INIT: Phase.INDEX,
        Phase.INDEX: Phase.TRIAGE,
        Phase.TRIAGE: Phase.ANALYZE,
        Phase.ANALYZE: Phase.VERIFY,
        Phase.VERIFY: Phase.REPORT,
    }

    def transition(self, state: AgentState, target: Phase) -> AgentState:
        if not isinstance(state, AgentState):
            raise TypeError("state must be an AgentState")
        target = Phase(target)
        expected = self._NEXT.get(state.phase)
        if expected is not target:
            raise InvalidPhaseTransition(
                "illegal Harness phase transition: {} -> {}".format(state.phase.value, target.value)
            )
        return replace(
            state,
            phase=target,
            checkpoint_sequence=state.checkpoint_sequence + 1,
        )

