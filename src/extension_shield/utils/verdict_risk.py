"""Read decision fields consistently and keep consumer risk labels aligned."""

from dataclasses import dataclass
from typing import Any, Dict, List, Mapping, Optional

from extension_shield.scoring.models import Decision


@dataclass(frozen=True)
class VerdictDetails:
    verdict: str
    authority: str | None
    reasons: tuple[str, ...]


def is_organization_authority(value: Any) -> bool:
    return isinstance(value, str) and value.strip().lower() in ("org_block", "org_allow_exception")


def _mapping(value: Any) -> Mapping[str, Any]:
    return value if isinstance(value, Mapping) else {}


def _details(verdict: Any, authority: Any, reasons: Any) -> VerdictDetails | None:
    if is_organization_authority(authority):
        return None
    normalized = verdict.strip().upper() if isinstance(verdict, str) else None
    if normalized not in (Decision.ALLOW.value, Decision.NEEDS_REVIEW.value, Decision.BLOCK.value):
        return None
    return VerdictDetails(
        verdict=normalized,
        authority=authority if isinstance(authority, str) and authority.strip() else None,
        reasons=(
            tuple(reason for reason in reasons if isinstance(reason, str))
            if isinstance(reasons, (list, tuple))
            else ()
        ),
    )


def resolve_authoritative_decision(
    payload: Mapping[str, Any] | None, *, include_scoring: bool = True
) -> VerdictDetails | None:
    """Read the governance result, preserving verdict, authority, and reason provenance.

    The stored Decision Authority result outranks serialized aliases. Scoring
    decisions are fallback detail for consumers that support pre-governance rows.
    """
    payload = _mapping(payload)
    summary = _mapping(payload.get("summary"))
    bundles = tuple(_mapping(source.get("governance_bundle")) for source in (payload, summary))
    decisions = tuple(_mapping(bundle.get("decision")) for bundle in bundles)
    scopes = (payload, summary, *decisions)
    if any(
        is_organization_authority(source.get(key))
        for source in scopes
        for key in ("authority", "final_authority", "decision_authority")
    ):
        # The response boundary must replay scoped history before aliases are used.
        return None
    for bundle in bundles:
        decision = _mapping(bundle.get("decision"))
        final = _details(
            decision.get("final_verdict"),
            decision.get("final_authority"),
            decision.get("final_reasons"),
        )
        if final is not None:
            return final

    for source in (payload, summary):
        for alias in ("final_verdict", "governance_verdict"):
            final = _details(
                source.get(alias), source.get("final_authority"), source.get("final_reasons")
            )
            if final is not None:
                return final

    if include_scoring:
        for source in (payload, *bundles, summary):
            scoring = _mapping(source.get("scoring_v2"))
            final = _details(
                scoring.get("decision"),
                scoring.get("decision_authority"),
                scoring.get("decision_reasons") or scoring.get("reasons"),
            )
            if final is not None:
                return final
        return _details(
            payload.get("decision_v2"),
            payload.get("decision_authority"),
            payload.get("decision_reasons_v2"),
        )
    return None


def resolve_authoritative_verdict(payload: Mapping[str, Any] | None) -> str | None:
    """Return the verdict from the selected decision source."""
    decision = resolve_authoritative_decision(payload)
    return decision.verdict if decision else None


def coherent_risk_level(final_verdict: Any, risk_level: Any) -> Any:
    """Apply a display risk floor without changing numeric scores."""
    verdict = str(final_verdict or "").upper()
    normalized_risk = str(risk_level or "").lower()

    if verdict == "BLOCK" and normalized_risk not in {"high", "critical"}:
        return "high"
    if verdict == "NEEDS_REVIEW" and normalized_risk in {"", "low", "none", "unknown"}:
        return "medium"
    return risk_level


VERDICT_RISK_LEVELS = {
    Decision.ALLOW.value: "low",
    Decision.NEEDS_REVIEW.value: "medium",
    Decision.BLOCK.value: "high",
}


def verdict_risk_level(final_verdict: Any) -> str:
    """The risk level a verdict implies, for reports scanned without a score.

    Since the weighted score was removed (phase 7.6), new scans take their
    `overall_risk` and `risk_level` from the verdict alone. Reports scanned
    earlier keep the level they were saved with.
    """
    return VERDICT_RISK_LEVELS.get(str(final_verdict or "").upper(), "unknown")


_RISK_LEVELS = frozenset({"critical", "high", "medium", "low", "none"})


def stored_risk_level(payload: Mapping[str, Any] | None) -> str | None:
    """The risk level a report was saved with, from its stored `scoring_v2` block."""
    payload = _mapping(payload)
    summary = _mapping(payload.get("summary"))
    for source in (
        payload,
        _mapping(payload.get("governance_bundle")),
        summary,
        _mapping(summary.get("governance_bundle")),
    ):
        level = _mapping(source.get("scoring_v2")).get("risk_level")
        if isinstance(level, str) and level.lower() in _RISK_LEVELS:
            return level.lower()
    return None


def coherent_risk_level_for_payload(payload: Mapping[str, Any] | None, risk_level: Any) -> Any:
    """Resolve verdict from a payload and return the coherent risk label."""
    return coherent_risk_level(resolve_authoritative_verdict(payload), risk_level)


_ASSESSMENT_FIELDS = ("dimension", "level", "coverage")


def decision_assessments(payload: Mapping[str, Any] | None) -> Optional[List[Dict[str, str]]]:
    """The assessments behind the served verdict: level and coverage per dimension.

    Only when the decision table decided the verdict being served: the row,
    the policy and the assessments come with that decision, and an incomplete
    replay or the rollback chain has none. Findings are not included.
    """
    payload = _mapping(payload)
    decision = _mapping(_mapping(payload.get("governance_bundle")).get("decision"))
    summary = _mapping(payload.get("summary"))
    if any(
        is_organization_authority(source.get(key))
        for source in (payload, summary, decision)
        for key in ("authority", "final_authority", "decision_authority")
    ):
        # An organization's own policy decided: its assessments are not public.
        return None
    if (
        not decision
        or "replay_status" in decision
        or not decision.get("deciding_row")
        or decision.get("final_verdict") != payload.get("final_verdict")
        or not isinstance(decision.get("assessments"), list)
    ):
        return None
    rows = []
    for entry in decision["assessments"]:
        if not isinstance(entry, Mapping) or not all(
            isinstance(entry.get(field), str) for field in _ASSESSMENT_FIELDS
        ):
            return None
        rows.append({field: entry[field] for field in _ASSESSMENT_FIELDS})
    return rows or None
