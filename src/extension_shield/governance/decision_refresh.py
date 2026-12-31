"""Replay cached baseline decisions from persisted inputs and current rulepacks.

A decision stamp records a completed evaluation. It does not establish evidence
completeness or authorize organization policy on a subsequent request.
"""

from __future__ import annotations

import logging
from dataclasses import dataclass
from itertools import chain
from pathlib import Path
from types import SimpleNamespace
from typing import Any, Dict, List, Optional, Tuple, TypeVar

from extension_shield.governance import RulesEngine
from extension_shield.governance.retired_evidence import (
    is_retired_evidence,
    mentions_retired_provider,
)
from extension_shield.scoring.decision import OrgPolicy, resolve as resolve_decision
from extension_shield.scoring.gates import HardGates
from extension_shield.scoring.stored_block import SCORING_VERSION, WEIGHTS_VERSION
from extension_shield.utils.verdict_risk import is_organization_authority

logger = logging.getLogger(__name__)

# Bump when the governance decision logic changes in a way that can alter a
# stored verdict: rulepack `advisory` semantics, a rule's verdict, the resolve()
# precedence chain, or this recompute. Only complete replay receives this stamp.
DECISION_VERSION = "2.15.0"

_RULEPACKS_DIR = Path(__file__).parent / "rulepacks"

# Module-level cache: rulepacks rarely change at runtime, and loading parses YAML
# off disk. The process is restarted (clearing this) whenever the source reloads.
_RULEPACKS_CACHE: Optional[Tuple[List[Dict[str, Any]], List[str]]] = None


def _load_rulepacks() -> Tuple[List[Dict[str, Any]], List[str]]:
    global _RULEPACKS_CACHE
    if _RULEPACKS_CACHE is None:
        _RULEPACKS_CACHE = RulesEngine.load_rulepacks_with_report(str(_RULEPACKS_DIR))
    return _RULEPACKS_CACHE


_COVERAGE_FIELDS = (
    "coverage_review_reasons",
    "coverage_cap_applied",
    "coverage_cap_reason",
    "insufficient_data",
    "insufficient_data_reason",
)
_INCOMPLETE_REASON = "Stored scan evidence is incomplete; manual review is required."
_MISSING_WARNING_REASON = "A stored security or privacy warning requires manual review."
_INDEPENDENT_GATES = frozenset(HardGates.GATES)
_MISSING_BLOCK_REASON = "A stored baseline security gate requires blocking."


def has_current_scoring_version(scoring: Any) -> bool:
    return (
        isinstance(scoring, dict)
        and scoring.get("scoring_version") == SCORING_VERSION
        and scoring.get("weights_version") == WEIGHTS_VERSION
    )


def valid_confidence(value: Any) -> bool:
    return type(value) in (int, float) and 0 <= value <= 1


def _reason_list(value: Any) -> List[str]:
    if not isinstance(value, list):
        return []
    return [reason for reason in value if isinstance(reason, str) and reason.strip()]


def _validated_gates(
    scoring: Dict[str, Any],
) -> Tuple[List[tuple[str, ...]], List[tuple[str, ...]], bool]:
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
        gate_id = gate.get("gate_id")
        if (
            not isinstance(gate_id, str)
            or gate_id not in _INDEPENDENT_GATES
            or is_retired_evidence(gate, named=True)
        ):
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
            triggered_ids.append(gate_id)
        reasons = [reason for reason in reasons if not mentions_retired_provider(reason)]
        if verdict == "BLOCK":
            blocking.append(tuple(reasons or [_MISSING_BLOCK_REASON]))
        elif verdict == "WARN":
            warning.append(tuple(reasons or [_MISSING_WARNING_REASON]))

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
            if state is not True or (
                "coverage_review_reasons" in coverage and reason not in reasons
            ):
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
    if (
        reasons
        and coverage.get("coverage_cap_applied") is False
        and coverage.get("insufficient_data") is False
    ):
        complete = False
    return reasons, complete


def _trusted_extension_matches(bundle: dict, extension_id: str) -> bool:
    scoring = bundle.get("scoring_v2")
    if not isinstance(scoring, dict):
        return False
    pack = bundle.get("signal_pack")
    explanation = scoring.get("explanation")
    persisted_ids = (
        pack.get("extension_id") if isinstance(pack, dict) else None,
        scoring.get("extension_id"),
        explanation.get("extension_id") if isinstance(explanation, dict) else None,
    )
    identifiers = [value for value in persisted_ids if value is not None]
    return bool(extension_id and identifiers) and all(
        value == extension_id for value in identifiers
    )


def _saved_rule_inputs(bundle: dict) -> Optional[Dict[str, Any]]:
    """The saved inputs the rules engine reads, or None when one is unusable."""
    facts = bundle.get("facts")
    context = bundle.get("context")
    store_listing = bundle.get("store_listing")
    signals_obj = bundle.get("signals")
    signals = signals_obj.get("signals") if isinstance(signals_obj, dict) else signals_obj
    rulepack_ids = context.get("rulepacks") if isinstance(context, dict) else None
    usable = (
        isinstance(facts, dict)
        and isinstance(store_listing, dict)
        and isinstance(rulepack_ids, list)
        and bool(rulepack_ids)
        and all(isinstance(item, str) and item.strip() for item in rulepack_ids)
        and isinstance(signals, list)
        and all(
            isinstance(item, dict) and isinstance(item.get("type"), str) and item["type"].strip()
            for item in signals
        )
    )
    if not usable:
        return None
    return {"facts": facts, "signals": signals, "store_listing": store_listing, "context": context}


def evaluate_saved_rules(bundle: dict, scan_id: str) -> Tuple[Any, List[str]]:
    """Run the current rulepacks on a bundle's saved inputs. Raises when they are unusable."""
    inputs = _saved_rule_inputs(bundle)
    if inputs is None:
        raise ValueError("saved rule inputs are incomplete")
    rulepacks, load_errors = _load_rulepacks()
    result = RulesEngine(rulepacks, load_errors=load_errors).evaluate(scan_id=scan_id, **inputs)
    return result, load_errors


def _rule_reason(rule) -> str:
    """What a rule found, else its action, else its explanation."""
    return (
        getattr(rule, "finding", "") or rule.recommended_action or rule.explanation
    )


def _validated_rules(bundle: dict, scan_id: str) -> tuple[list[str], list[str], bool]:
    rules_complete = _saved_rule_inputs(bundle) is not None
    baseline_block_reasons: List[str] = []
    baseline_review_reasons: List[str] = []
    if rules_complete:
        try:
            result, load_errors = evaluate_saved_rules(bundle, scan_id)
            rules_complete = not load_errors
            for rule in result.rule_results:
                if rule.rulepack == "__engine__" or rule.explanation.startswith(
                    "Error during evaluation:"
                ):
                    rules_complete = False
                if not getattr(rule, "advisory", False):
                    if rule.verdict == "BLOCK":
                        baseline_block_reasons.append(_rule_reason(rule))
                    elif rule.verdict == "NEEDS_REVIEW":
                        baseline_review_reasons.append(_rule_reason(rule))
        except Exception:
            logger.warning("Could not replay persisted governance policy inputs")
            rules_complete = False

    return baseline_block_reasons, baseline_review_reasons, rules_complete


@dataclass
class _ReplayEvidence:
    blocking: list[tuple[str, ...]]
    warnings: list[tuple[str, ...]]
    coverage: list[str]
    rule_blocks: list[str]
    rule_reviews: list[str]


def _read_evidence(
    bundle: dict, coverage_fallbacks: tuple[dict, ...], scan_id: str
) -> _ReplayEvidence:
    """The validated gate, rule and coverage evidence of a saved bundle. Saved
    scores, confidence and verdicts are not read: they cannot decide a replay."""
    scoring = bundle.get("scoring_v2")
    scoring = scoring if isinstance(scoring, dict) else {}
    block, warn, _ = _validated_gates(scoring)
    current_fallbacks = tuple(
        fallback for fallback in coverage_fallbacks if has_current_scoring_version(fallback)
    )
    coverage = [
        _validated_coverage(scoring, fallback) for fallback in (current_fallbacks or ({},))
    ]
    rule_blocks, rule_reviews, _ = _validated_rules(bundle, scan_id)
    return _ReplayEvidence(
        blocking=block,
        warnings=warn,
        coverage=[
            reason for reason in _merge_values([reasons for reasons, _ in coverage])
            if not mentions_retired_provider(reason)
        ],
        rule_blocks=rule_blocks,
        rule_reviews=rule_reviews,
    )


_Reason = TypeVar("_Reason", str, tuple[str, ...])


def _merge_values(groups: list[list[_Reason]]) -> list[_Reason]:
    """Preserve a single snapshot's order and canonicalize conflicting copies."""
    if all(group == groups[0] for group in groups):
        return groups[0]
    return sorted(set(chain.from_iterable(groups)))


def _merge_gate_evidence(
    groups: list[list[tuple[str, ...]]], legacy: list[list[tuple[str, ...]]]
) -> tuple[list[tuple[str, ...]], bool]:
    gates = _merge_values(groups)
    additions = set(chain.from_iterable(legacy)) - set(gates)
    if not additions:
        return gates, False
    return sorted(set(gates) | additions), True


def replay_final_decision(
    bundles: tuple[dict, ...],
    *,
    legacy_scoring: tuple[dict, ...] = (),
    coverage_fallbacks: tuple[dict, ...] = (),
    provider_review_reason: str | None = None,
    manual_review_reasons: tuple[str, ...] = (),
    org_policy: OrgPolicy | None = None,
    extension_id: str = "",
    scan_id: str = "recompute",
) -> dict:
    """Resolve jointly from validated baseline inputs, in resolve()'s baseline mode.

    For a saved scan the decision table cannot replay. The result is never ALLOW
    and never complete: it is marked `replay_status: incomplete`, so the report is
    served with "Rescan needed".
    """
    records = [_read_evidence(bundle, coverage_fallbacks, scan_id) for bundle in bundles or ({},)]
    coverage = _merge_values([record.coverage for record in records])
    coverage.extend(reason for reason in manual_review_reasons if reason not in coverage)
    if provider_review_reason:
        coverage = [*coverage, provider_review_reason]
    rule_blocks = _merge_values([record.rule_blocks for record in records])
    legacy_gates = [_validated_gates(scoring) for scoring in legacy_scoring]
    blocking, _ = _merge_gate_evidence(
        [record.blocking for record in records], [blocks for blocks, _, _ in legacy_gates]
    )
    warnings, _ = _merge_gate_evidence(
        [record.warnings for record in records], [warns for _, warns, _ in legacy_gates]
    )
    trusted_policy = None
    if (
        org_policy is not None
        and bundles
        and all(_trusted_extension_matches(bundle, extension_id) for bundle in bundles)
    ):
        trusted_policy = org_policy

    final = resolve_decision(
        extension_id=extension_id,
        blocking_gates=[SimpleNamespace(reasons=group) for group in blocking],
        warning_gates=[SimpleNamespace(reasons=group) for group in warnings],
        baseline_block_reasons=rule_blocks,
        baseline_review_reasons=_merge_values([record.rule_reviews for record in records]),
        extra_review_reasons=[*coverage, _INCOMPLETE_REASON],
        org_policy=trusted_policy,
    )

    reasons = list(dict.fromkeys(final.reasons))
    if (
        provider_review_reason
        and provider_review_reason not in reasons
        and not is_organization_authority(final.authority)
    ):
        reasons.append(provider_review_reason)
    if not is_organization_authority(final.authority) and _INCOMPLETE_REASON not in reasons:
        reasons.append(_INCOMPLETE_REASON)
    return {
        "final_verdict": final.verdict.value,
        "final_authority": final.authority,
        "final_reasons": reasons,
        "insufficient_data": final.insufficient_data,
        "replay_status": "incomplete",
    }


def recompute_final_decision(
    governance_bundle: Dict[str, Any],
    *,
    scoring_fallback: Optional[Dict[str, Any]] = None,
    org_policy: Optional[OrgPolicy] = None,
    extension_id: Optional[str] = None,
    scan_id: str = "recompute",
) -> Optional[Dict[str, Any]]:
    """Replay one stored bundle, optionally with policy from a trusted caller."""
    if not isinstance(governance_bundle, dict):
        return None
    fallback = (scoring_fallback,) if isinstance(scoring_fallback, dict) else ()
    return replay_final_decision(
        (governance_bundle,),
        legacy_scoring=fallback,
        coverage_fallbacks=fallback,
        org_policy=org_policy,
        extension_id=extension_id or "",
        scan_id=scan_id,
    )
