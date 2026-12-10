"""Practice-mode decisions: other decision models run on the same evidence.

The live verdict comes from `resolve()` with the shipped policy. This module
records what the other decision models say for the same scan, so they can be
compared with it:

- `current`     the live verdict, copied for reference.
- `weighted_score`  the weighted-score chain (thresholds, gates, rulepacks and the
                low-confidence rung). Recorded while the decision table is the
                live verdict; before that it is `current`.
- `decision_table`  the evidence-graded decision table (ADR 0006), policy version 0:
                gate conditions, rulepack results and bundled-rule matches become
                findings, graded by impact and evidence basis; resolve() reads only
                the three dimension assessments. No score decides.

`local_only` (a weighted score from package factors only) was retired in 0.4.0:
it answered its question and rebuilt layer scores the table does not read. Stored
practice results from earlier versions keep it.

The output is stored beside the scan record and is never part of a report. A model
that fails is left out; it never affects the scan or the other models.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, Optional, Sequence

from extension_shield.scoring import decision_table
from extension_shield.scoring.models import ScoringResult

logger = logging.getLogger(__name__)

SHADOW_VERSION = "0.4.0"

def _summary(decision: Any, **scores: Any) -> Dict[str, Any]:
    return {
        "verdict": decision.verdict.value,
        "authority": decision.authority,
        "reasons": list(decision.reasons)[:4],
        **scores,
    }


def evaluate_shadow(
    *,
    scoring_result: ScoringResult,
    live_decision: Any,
    blocking_gates: Sequence[Any] = (),
    warning_gates: Sequence[Any] = (),
    baseline_block_reasons: Optional[Sequence[str]] = None,
    baseline_review_reasons: Optional[Sequence[str]] = None,
    gate_results: Optional[Sequence[Any]] = None,
    rule_results: Optional[Sequence[Any]] = None,
    sast_findings: Optional[Sequence[Any]] = None,
    subject_id: Optional[str] = None,
    weighted_decision: Any = None,
    table_summary: Optional[Dict[str, Any]] = None,
) -> Optional[Dict[str, Any]]:
    """What each candidate model decides for this scan. Never raises.

    `decision_table` needs every gate result (not only triggered ones), the
    rulepack results and the SAST matches; it is left out when they are not given.
    A caller that has already evaluated the table passes its `table_summary`.
    `weighted_decision` is the weighted-score chain's decision when it is not the
    live one. The gate and baseline arguments fed the retired `local_only` model;
    they are accepted and unused until the weighted chain is removed (phase 7).
    """
    try:
        live_scores = dict(
            overall=scoring_result.overall_score,
            security=scoring_result.security_score,
            privacy=scoring_result.privacy_score,
            governance=scoring_result.governance_score,
        )
        models: Dict[str, Dict[str, Any]] = {"current": _summary(live_decision, **live_scores)}
        if weighted_decision is not None:
            models["weighted_score"] = _summary(weighted_decision, **live_scores)

        if table_summary is not None:
            models["decision_table"] = table_summary
        elif gate_results is not None and rule_results is not None:
            try:
                decision, findings, observations = decision_table.evaluate(
                    extension_id=scoring_result.extension_id or "",
                    gate_results=gate_results,
                    rule_results=rule_results,
                    sast_findings=sast_findings or (),
                    subject_id=subject_id,
                    coverage_gaps=list(scoring_result.coverage_review_reasons or []),
                    analyzed=not scoring_result.insufficient_data,
                )
                models["decision_table"] = decision_table.summarize(
                    decision, findings, observations
                )
            except Exception:
                logger.warning("Decision table practice model failed", exc_info=True)

        live_verdict = models["current"]["verdict"]
        return {
            "shadow_version": SHADOW_VERSION,
            "models": models,
            "agrees_with_current": {
                name: model["verdict"] == live_verdict
                for name, model in models.items()
                if name != "current"
            },
        }
    except Exception:
        logger.warning("Shadow decision models failed", exc_info=True)
        return None
