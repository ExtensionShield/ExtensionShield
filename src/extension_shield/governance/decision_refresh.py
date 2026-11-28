"""Replay cached baseline decisions from persisted inputs and current rulepacks.

A decision stamp records a completed evaluation. It does not establish evidence
completeness or authorize organization policy on a subsequent request.
"""

from __future__ import annotations

import logging
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Tuple

from extension_shield.governance import RulesEngine
from extension_shield.scoring.decision import OrgPolicy, resolve as resolve_decision

logger = logging.getLogger(__name__)

# Bump when the governance decision logic changes in a way that can alter a
# stored verdict: rulepack `advisory` semantics, a rule's verdict, the resolve()
# precedence chain, or this recompute. Rows whose stored decision_version differs
# are refreshed on read (see api/payload_helpers.upgrade_legacy_payload).
DECISION_VERSION = "2.1.1"

_RULEPACKS_DIR = Path(__file__).parent / "rulepacks"

# Module-level cache: rulepacks rarely change at runtime, and loading parses YAML
# off disk. The process is restarted (clearing this) whenever the source reloads.
_RULEPACKS_CACHE: Optional[Tuple[List[Dict[str, Any]], List[str]]] = None


def _load_rulepacks() -> Tuple[List[Dict[str, Any]], List[str]]:
    global _RULEPACKS_CACHE
    if _RULEPACKS_CACHE is None:
        _RULEPACKS_CACHE = RulesEngine.load_rulepacks_with_report(str(_RULEPACKS_DIR))
    return _RULEPACKS_CACHE


_NUMERIC_SCORES = ("overall_score", "security_score", "privacy_score", "governance_score")
_COVERAGE_FIELDS = (
    "coverage_review_reasons", "coverage_cap_applied", "coverage_cap_reason",
    "insufficient_data", "insufficient_data_reason",
)
_INCOMPLETE_REASON = "Stored scan evidence is incomplete; manual review is required."
_MISSING_WARNING_REASON = "A stored security or privacy warning requires manual review."


def valid_score(value: Any) -> bool:
    return type(value) is int and 0 <= value <= 100


def valid_confidence(value: Any) -> bool:
    return type(value) in (int, float) and 0 <= value <= 1


def _reason_list(value: Any) -> List[str]:
    if not isinstance(value, list):
        return []
    return [reason for reason in value if isinstance(reason, str) and reason.strip()]


def _validated_gates(
    scoring: Dict[str, Any],
) -> Tuple[List[SimpleNamespace], List[SimpleNamespace], bool]:
    """Keep affirmative gate evidence even when its details cannot be replayed fully."""
    stored = scoring.get("gate_results")
    if not isinstance(stored, list):
        return [], [], False
    complete = True
    blocking, warning = [], []
    triggered_ids = []
    for gate in stored:
        if not isinstance(gate, dict) or type(gate.get("triggered")) is not bool:
            complete = False
            continue
        triggered = gate["triggered"]
        verdict = gate.get("decision")
        if verdict not in ("ALLOW", "WARN", "BLOCK") or triggered != (verdict != "ALLOW"):
            complete = False
            continue
        raw_reasons = gate.get("reasons")
        reasons = _reason_list(raw_reasons)
        complete &= (
            valid_confidence(gate.get("confidence"))
            and isinstance(raw_reasons, list)
            and len(reasons) == len(raw_reasons)
            and (not triggered or bool(reasons))
        )
        if triggered:
            triggered_ids.append(gate.get("gate_id"))
        if verdict == "BLOCK":
            blocking.append(SimpleNamespace(reasons=reasons))
        elif verdict == "WARN":
            warning.append(SimpleNamespace(reasons=reasons or [_MISSING_WARNING_REASON]))

    recorded_ids = scoring.get("hard_gates_triggered")
    if "hard_gates_triggered" in scoring:
        complete &= (
            isinstance(recorded_ids, list)
            and all(isinstance(key, str) and key in triggered_ids for key in recorded_ids)
            and all(isinstance(key, str) and key in recorded_ids for key in triggered_ids)
        )
    return blocking, warning, complete


def _validated_coverage(
    scoring: Dict[str, Any], fallback: Dict[str, Any]
) -> Tuple[List[str], bool]:
    # Modern nested metadata is a coherent unit. Legacy representations can
    # fill missing fields, but a flat copy cannot override a nested indicator.
    coverage = {key: scoring[key] for key in _COVERAGE_FIELDS if key in scoring}
    if "coverage_review_reasons" not in coverage:
        for key in _COVERAGE_FIELDS:
            if key in fallback and (key != "coverage_review_reasons" or not coverage):
                coverage.setdefault(key, fallback[key])

    explicit = coverage.get("coverage_review_reasons")
    reasons = _reason_list(explicit)
    complete = bool(coverage)
    if "coverage_review_reasons" in coverage:
        complete &= isinstance(explicit, list) and len(reasons) == len(explicit)
    for flag, field in (
        ("insufficient_data", "insufficient_data_reason"),
        ("coverage_cap_applied", "coverage_cap_reason"),
    ):
        state = coverage.get(flag)
        reason = coverage.get(field)
        if flag in coverage and type(state) is not bool:
            complete = False
        if reason is not None and (not isinstance(reason, str) or not reason.strip()):
            complete = False
        if isinstance(reason, str) and reason.strip():
            if state is not True or ("coverage_review_reasons" in coverage and reason not in reasons):
                complete = False
            if reason not in reasons:
                reasons.append(reason)
        elif state is True:
            # The positive flag alone requires review. Historical snapshots may
            # lack its text, and a modern empty list contradicts that flag.
            complete = False
            if not reasons:
                reasons.append("Analysis coverage was limited; manual review required")
    if "coverage_review_reasons" not in coverage and not any(
        type(coverage.get(flag)) is bool for flag in ("coverage_cap_applied", "insufficient_data")
    ):
        complete = False
    if reasons and coverage.get("coverage_cap_applied") is False and coverage.get("insufficient_data") is False:
        complete = False
    return reasons, complete


def _trusted_extension_matches(bundle: Dict[str, Any], scoring: Dict[str, Any], extension_id: Optional[str]) -> bool:
    pack = bundle.get("signal_pack")
    explanation = scoring.get("explanation")
    persisted_ids = (
        pack.get("extension_id") if isinstance(pack, dict) else None,
        scoring.get("extension_id"),
        explanation.get("extension_id") if isinstance(explanation, dict) else None,
    )
    identifiers = [value for value in persisted_ids if value is not None]
    return bool(extension_id and identifiers) and all(value == extension_id for value in identifiers)


def recompute_final_decision(
    governance_bundle: Dict[str, Any],
    *,
    insufficient_data: bool = False,
    scoring_fallback: Optional[Dict[str, Any]] = None,
    org_policy: Optional[OrgPolicy] = None,
    extension_id: Optional[str] = None,
    scan_id: str = "recompute",
) -> Optional[Dict[str, Any]]:
    """Replay persisted baseline evidence.

    Public callers use the defaults. Internal callers may supply policy already
    selected for an authorized organization and a trusted extension identity.
    The persisted decision or request claims cannot authorize an override.
    Incomplete evidence can still justify BLOCK or review, without a version stamp.
    """
    if not isinstance(governance_bundle, dict):
        return None

    sv2 = governance_bundle.get("scoring_v2")
    if not isinstance(sv2, dict):
        sv2 = {}
    fallback = scoring_fallback if isinstance(scoring_fallback, dict) else {}
    scores = {field: sv2[field] if valid_score(sv2.get(field)) else 100 for field in _NUMERIC_SCORES}
    confidence = sv2.get("overall_confidence")
    scores_complete = all(valid_score(sv2.get(field)) for field in _NUMERIC_SCORES)
    confidence_complete = valid_confidence(confidence)
    scoring_verdict_complete = "decision" not in sv2 or sv2["decision"] in ("ALLOW", "NEEDS_REVIEW", "BLOCK")

    blocking_gates, warning_gates, gates_complete = _validated_gates(sv2)
    coverage_reasons, coverage_complete = _validated_coverage(sv2, fallback)
    facts = governance_bundle.get("facts")
    context = governance_bundle.get("context")
    store_listing = governance_bundle.get("store_listing")
    signals_obj = governance_bundle.get("signals")
    signals = signals_obj.get("signals") if isinstance(signals_obj, dict) else signals_obj
    rulepack_ids = context.get("rulepacks") if isinstance(context, dict) else None
    rules_complete = (
        isinstance(facts, dict)
        and isinstance(store_listing, dict)
        and isinstance(rulepack_ids, list)
        and bool(rulepack_ids)
        and all(isinstance(item, str) and item.strip() for item in rulepack_ids)
        and isinstance(signals, list)
        and all(isinstance(item, dict) and isinstance(item.get("type"), str) and item["type"].strip()
                for item in signals)
    )
    baseline_block_reasons: List[str] = []
    baseline_review_reasons: List[str] = []
    if rules_complete:
        try:
            rulepacks, load_errors = _load_rulepacks()
            result = RulesEngine(rulepacks, load_errors=load_errors).evaluate(
                scan_id=scan_id, facts=facts, signals=signals, store_listing=store_listing, context=context
            )
            rules_complete = not load_errors
            for rule in result.rule_results:
                if rule.rulepack == "__engine__" or rule.explanation.startswith("Error during evaluation:"):
                    rules_complete = False
                if not getattr(rule, "advisory", False):
                    if rule.verdict == "BLOCK":
                        baseline_block_reasons.append(rule.recommended_action or rule.explanation)
                    elif rule.verdict == "NEEDS_REVIEW":
                        baseline_review_reasons.append(rule.recommended_action or rule.explanation)
        except Exception:
            logger.warning("Could not replay persisted governance policy inputs")
            rules_complete = False

    stored = governance_bundle.get("decision")
    stored = stored if isinstance(stored, dict) else {}
    recorded_insufficient = stored.get("insufficient_data")
    complete = all((
        scores_complete, confidence_complete, scoring_verdict_complete,
        gates_complete, coverage_complete, rules_complete,
        "insufficient_data" not in stored or type(recorded_insufficient) is bool,
    ))
    if stored.get("final_verdict") == "BLOCK":
        authority = stored.get("final_authority")
        if authority == "hard_gate" and not blocking_gates:
            blocking_gates.append(SimpleNamespace(reasons=["A stored baseline security gate requires blocking."]))
            complete = False
        if authority == "baseline_governance" and not rules_complete:
            baseline_block_reasons.append("A stored baseline governance finding requires blocking.")
    if not complete:
        coverage_reasons.append(_INCOMPLETE_REASON)

    trusted_policy = (
        org_policy
        if org_policy is not None and _trusted_extension_matches(governance_bundle, sv2, extension_id)
        else None
    )
    decision_inputs = dict(
        extension_id=extension_id or "",
        **scores,
        blocking_gates=blocking_gates,
        warning_gates=warning_gates,
        overall_confidence=confidence if confidence_complete else 0.0,
        insufficient_data=insufficient_data or sv2.get("insufficient_data") is True,
        extra_review_reasons=coverage_reasons,
        baseline_block_reasons=baseline_block_reasons,
        baseline_review_reasons=baseline_review_reasons,
        org_policy=trusted_policy,
    )
    final = resolve_decision(**decision_inputs)
    if final.authority == "score_pass" and (
        sv2.get("decision") in ("BLOCK", "NEEDS_REVIEW") or recorded_insufficient is True
    ):
        # A contradictory scoring or coverage snapshot cannot prove a clean
        # result. The stored insufficient-data bit also covers low confidence.
        complete = False
        coverage_reasons.append(_INCOMPLETE_REASON)
        final = resolve_decision(**decision_inputs)
    reasons = final.reasons
    if not complete and _INCOMPLETE_REASON not in reasons and final.authority not in ("org_allow_exception", "org_block"):
        reasons = [*reasons, _INCOMPLETE_REASON]
    decision = {
        "final_verdict": final.verdict.value,
        "final_authority": final.authority,
        "final_reasons": reasons,
        "insufficient_data": final.insufficient_data,
    }
    if complete:
        decision["decision_version"] = DECISION_VERSION
    else:
        decision["replay_status"] = "incomplete"
    return decision
