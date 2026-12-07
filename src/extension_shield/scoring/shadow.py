"""Practice-mode decisions: other decision models run on the same evidence.

The live verdict comes from `resolve()` with the shipped policy. This module asks
what two candidate models would have said for the same scan, so the three can be
compared before anything changes:

- `current`     the live verdict, copied for reference.
- `local_only`  the same weighted score, but built only from factors read from the
                package itself. ChromeStats, Webstore, Maintenance and Consistency
                leave the score; ToSViolations is left to its gate and rulepack.
                Layer weights and thresholds are unchanged.
- `rule_table`  no score thresholds. Gates, baseline rules, coverage and confidence
                decide; nothing fired with complete coverage is ALLOW.

Every model goes through `resolve()`, so there is still one precedence chain. The
output is stored beside the scan record and is never part of a report.
"""

from __future__ import annotations

import logging
from typing import Any, Dict, List, Optional, Sequence

from extension_shield.scoring.decision import DecisionPolicy, resolve
from extension_shield.scoring.models import LayerScore, ScoringResult
from extension_shield.scoring.normalizers import SIGNAL_UNAVAILABLE
from extension_shield.scoring.weights import LAYER_WEIGHTS

logger = logging.getLogger(__name__)

SHADOW_VERSION = "0.1.0"

# Factors a scan can explain from the package and its declared listing fields.
LOCAL_FACTORS = {
    "security": {"SAST", "Obfuscation", "Manifest"},
    "privacy": {"PermissionsBaseline", "PermissionCombos", "NetworkExfil", "CaptureSignals"},
    "governance": {"DisclosureAlignment"},
}


class NoThresholdPolicy(DecisionPolicy):
    """Scores never decide: no score is below -1."""

    BLOCK_SCORE = -1
    REVIEW_SCORE = -1


def _layer_score(factors: Sequence[Any]) -> int:
    """The engine's layer formula: 100 x (1 - sum(w c s) / sum(w c))."""
    factors = [f for f in factors if SIGNAL_UNAVAILABLE not in f.flags]
    weighted_risk = sum(f.weight * f.confidence * f.severity for f in factors)
    weighted_confidence = sum(f.weight * f.confidence for f in factors)
    if not factors or weighted_confidence == 0:
        return 100
    return round(100 * (1 - max(0.0, min(1.0, weighted_risk / weighted_confidence))))


def _overall(security: int, privacy: int, governance: int) -> int:
    return round(
        security * LAYER_WEIGHTS["security"]
        + privacy * LAYER_WEIGHTS["privacy"]
        + governance * LAYER_WEIGHTS["governance"]
    )


def _local_only_scores(result: ScoringResult) -> Optional[Dict[str, Any]]:
    layers: Dict[str, Optional[LayerScore]] = {
        "security": result.security_layer,
        "privacy": result.privacy_layer,
        "governance": result.governance_layer,
    }
    if any(layer is None for layer in layers.values()):
        return None

    scores: Dict[str, int] = {}
    dropped: List[str] = []
    for name, layer in layers.items():
        kept = [f for f in layer.factors if f.name in LOCAL_FACTORS[name]]
        dropped.extend(f.name for f in layer.factors if f.name not in LOCAL_FACTORS[name])
        # The live layer score is the full-factor score minus its gate penalty.
        # The same penalty applies here; only the factors change.
        penalty = max(0, _layer_score(layer.factors) - layer.score)
        scores[name] = max(0, _layer_score(kept) - penalty)

    overall = _overall(scores["security"], scores["privacy"], scores["governance"])
    # A coverage cap lowered the live score below its post-gate value. Keep the cap.
    if result.base_overall is not None and result.gate_penalty is not None:
        if result.overall_score < result.base_overall - result.gate_penalty:
            overall = min(overall, result.overall_score)
    return {**scores, "overall": overall, "dropped_factors": sorted(dropped)}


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
) -> Optional[Dict[str, Any]]:
    """What each candidate model decides for this scan. Never raises."""
    try:
        common = dict(
            extension_id=scoring_result.extension_id or "",
            blocking_gates=blocking_gates,
            warning_gates=warning_gates,
            overall_confidence=scoring_result.overall_confidence,
            insufficient_data=scoring_result.insufficient_data,
            extra_review_reasons=scoring_result.coverage_review_reasons,
            baseline_block_reasons=baseline_block_reasons,
            baseline_review_reasons=baseline_review_reasons,
        )
        live_scores = dict(
            overall=scoring_result.overall_score,
            security=scoring_result.security_score,
            privacy=scoring_result.privacy_score,
            governance=scoring_result.governance_score,
        )
        models: Dict[str, Dict[str, Any]] = {"current": _summary(live_decision, **live_scores)}

        local = _local_only_scores(scoring_result)
        if local is not None:
            decision = resolve(
                overall_score=local["overall"],
                security_score=local["security"],
                privacy_score=local["privacy"],
                governance_score=local["governance"],
                **common,
            )
            models["local_only"] = _summary(decision, **local)

        decision = resolve(
            overall_score=scoring_result.overall_score,
            security_score=scoring_result.security_score,
            privacy_score=scoring_result.privacy_score,
            governance_score=scoring_result.governance_score,
            policy=NoThresholdPolicy,
            **common,
        )
        models["rule_table"] = _summary(decision)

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
