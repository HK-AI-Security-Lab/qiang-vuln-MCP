"""Deterministic backend used to validate replay plumbing without model spend."""

from __future__ import annotations

from .contracts import ReplayVariantRequest, ReplayVariantResult


class DeterministicReplayBackend:
    def replay(self, request: ReplayVariantRequest) -> ReplayVariantResult:
        evidence_ids = request.baseline_evidence_ids
        if request.variant == "without_document_evidence":
            evidence_ids = tuple(value for value in evidence_ids if not value.startswith("doc_ev_"))
        elif request.variant == "without_code_evidence":
            evidence_ids = tuple(value for value in evidence_ids if value.startswith("doc_ev_"))
        else:
            raise ValueError("unsupported replay variant: {}".format(request.variant))

        has_code = any(not value.startswith("doc_ev_") for value in evidence_ids)
        verdict = request.baseline_verdict if has_code else "inconclusive"
        return ReplayVariantResult(
            variant=request.variant,
            verdict=verdict,
            evidence_ids=evidence_ids,
            tool_names=("deterministic_replay",),
            actual_tokens=min(64, request.token_budget),
            summary=(
                "Dry-run result only: filtered the baseline evidence set and did not call a model."
            ),
        )

