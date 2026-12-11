"""
Decision Authority - THE single source of truth for the final verdict.

Every served verdict comes from :func:`resolve`, so there is exactly one
precedence chain in the system. It has two modes.

Table mode (ADR 0006 §7), given ``assessments``:

    R1 org_block            - explicit organization blocklist        -> BLOCK
    R2 org_allow_exception  - explicit organization allow exception  -> ALLOW
    R3 a violation in any dimension                                  -> BLOCK
    R4 a concern                                                     -> NEEDS_REVIEW
    R5 incomplete required coverage                                  -> NEEDS_REVIEW
    R6 nothing above a note                                          -> ALLOW

Baseline mode, for an older report saved without the evidence the table reads:

    1. org_block / org_allow_exception, as above
    2. baseline_governance  - validated baseline rulepack BLOCK      -> BLOCK
    3. hard_gate            - validated hard gate BLOCK              -> BLOCK
    4. rescan_required      - anything else                          -> NEEDS_REVIEW

No score, threshold or confidence is read in either mode. Baseline mode never
allows. The weighted-score chain that decided before the table now only fills the
deprecated score fields (scoring/engine.py) until the legacy cleanup removes it.
Stored decisions keep the authorities it produced (score_threshold,
insufficient_data, low_confidence, score_pass); readers still accept them.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, List, Optional, Sequence, Set, Tuple

from extension_shield.scoring.models import Decision


# =============================================================================
# ORG POLICY (optional override inputs)
# =============================================================================

@dataclass(frozen=True)
class OrgPolicy:
    """Optional organization-level overrides.

    Defaults are empty, so when no org policy is supplied the chain reduces to
    the automated rows.
    """

    block_ids: Set[str] = field(default_factory=set)
    allow_ids: Set[str] = field(default_factory=set)

    def is_blocked(self, extension_id: str) -> bool:
        return bool(extension_id) and extension_id in self.block_ids

    def is_allowed(self, extension_id: str) -> bool:
        return bool(extension_id) and extension_id in self.allow_ids


# =============================================================================
# RESULT
# =============================================================================

@dataclass
class FinalDecision:
    """The single authoritative verdict plus which rung produced it."""

    verdict: Decision
    authority: str
    reasons: List[str] = field(default_factory=list)
    insufficient_data: bool = False
    # Table mode only (ADR 0006 §3): the row that decided, the policy it was
    # decided under, and the three assessments it read.
    deciding_row: str = ""
    policy_version: str = ""
    assessments: Tuple[Any, ...] = ()


def _gate_reasons(gates: Iterable[Any], limit: int = 2) -> List[str]:
    """Collect human-readable reasons from gate-like objects (duck-typed)."""
    out: List[str] = []
    for g in gates or []:
        reasons = getattr(g, "reasons", None) or []
        out.extend(list(reasons)[:limit])
    return out


# An automated ALLOW covers only the checks the scanner ran (ADR 0002, 2026-12 exception).
# Baseline mode: an older report saved without the evidence the table replays,
# and without trustworthy scores. resolve() decides it from validated block gates
# and rules alone; anything else needs review and a rescan. Never ALLOW.
RESCAN_NEEDED = (
    "Rescan needed: this report was made before the current checks, "
    "so its findings could not be re-checked."
)
RESCAN_REQUIRED_AUTHORITY = "rescan_required"

ALLOW_SCOPE_NOTE = (
    "Limited to the checks performed: static analysis of every code file, plus the manifest, "
    "permissions and available store listing data. Network behavior and threat-intelligence "
    "reputation were not assessed."
)


# =============================================================================
# THE ONE PRECEDENCE CHAIN
# =============================================================================

def _table_rows(assessments: Sequence[Any], policy_version: str) -> FinalDecision:
    """ADR 0006 rows R3 to R6. Coverage is checked after levels, so it never hides a violation."""
    assessments = tuple(assessments)
    if sorted(a.dimension for a in assessments) != ["governance", "privacy", "security"]:
        raise ValueError("table mode needs exactly one assessment per dimension")

    def decided(verdict: Decision, authority: str, row: str, reasons: List[str],
                insufficient: bool = False) -> FinalDecision:
        return FinalDecision(verdict, authority, reasons, insufficient, row, policy_version,
                             assessments)

    for level, verdict, authority, row in (
        ("violation", Decision.BLOCK, "table_violation", "R3"),
        ("concern", Decision.NEEDS_REVIEW, "table_concern", "R4"),
    ):
        hit = [a for a in assessments if a.level == level]
        if hit:
            reasons = [
                f"{a.dimension}: {level} ({', '.join(a.deciding_finding_ids[:3])})" for a in hit
            ]
            return decided(verdict, authority, row, reasons)
    gaps = [a for a in assessments if a.coverage != "complete"]
    if gaps:
        missing = list(dict.fromkeys(m for a in gaps for m in a.missing))
        reasons = [f"Required coverage is {gaps[0].coverage}"] + missing[:3]
        return decided(Decision.NEEDS_REVIEW, "table_coverage", "R5", reasons, True)
    return decided(
        Decision.ALLOW,
        "table_pass",
        "R6",
        ["No finding above a note in the checks performed", ALLOW_SCOPE_NOTE],
    )


def resolve(
    *,
    extension_id: str = "",
    blocking_gates: Sequence[Any] = (),
    warning_gates: Sequence[Any] = (),
    extra_review_reasons: Optional[Sequence[str]] = None,
    baseline_block_reasons: Optional[Sequence[str]] = None,
    baseline_review_reasons: Optional[Sequence[str]] = None,
    org_policy: Optional[OrgPolicy] = None,
    assessments: Optional[Sequence[Any]] = None,
    policy_version: str = "",
) -> FinalDecision:
    """Resolve the final verdict using one precedence chain.

    Args:
        extension_id: Extension ID (for org policy lookups).
        blocking_gates / warning_gates: baseline mode; validated hard-gate results
            (objects with ``.reasons``).
        extra_review_reasons: baseline mode; coverage-driven review reasons.
        baseline_block_reasons / baseline_review_reasons: baseline mode; validated
            governance rulepack verdicts.
        org_policy: optional organization overrides.
        assessments: table mode (ADR 0006). The three dimension assessments; every
            gate, rule and coverage input must then be left out, because the
            assessments already carry them.
        Baseline mode: no assessments. Only the org, rule-block and gate-block
            rungs can decide; otherwise NEEDS_REVIEW with authority
            ``rescan_required`` and RESCAN_NEEDED first. Never ALLOW.
        policy_version: table mode; recorded on the decision.

    Returns:
        FinalDecision with verdict, deciding authority, and reasons.
    """
    table = assessments is not None
    if table and (
        blocking_gates or warning_gates or extra_review_reasons
        or baseline_block_reasons or baseline_review_reasons
    ):
        raise ValueError("table mode reads assessments only; gates and rules are not inputs")

    # R1: explicit org BLOCK
    if org_policy is not None and org_policy.is_blocked(extension_id):
        return FinalDecision(
            verdict=Decision.BLOCK,
            authority="org_block",
            reasons=["Organization policy blocks this extension"],
            deciding_row="R1" if table else "",
            policy_version=policy_version,
            assessments=tuple(assessments or ()),
        )

    # R2: explicit org ALLOW exception (overrides every automated row below)
    if org_policy is not None and org_policy.is_allowed(extension_id):
        return FinalDecision(
            verdict=Decision.ALLOW,
            authority="org_allow_exception",
            reasons=["Organization policy explicitly allows this extension (exception)"],
            deciding_row="R2" if table else "",
            policy_version=policy_version,
            assessments=tuple(assessments or ()),
        )

    if table:
        return _table_rows(assessments, policy_version)

    # Baseline mode: a validated baseline governance BLOCK (rulepacks)
    if baseline_block_reasons:
        return FinalDecision(
            verdict=Decision.BLOCK,
            authority="baseline_governance",
            reasons=list(baseline_block_reasons)[:4],
        )

    # Baseline mode: a validated hard security/privacy gate BLOCK
    if blocking_gates:
        return FinalDecision(
            verdict=Decision.BLOCK,
            authority="hard_gate",
            reasons=_gate_reasons(blocking_gates) or ["Hard security/privacy gate triggered"],
        )

    return FinalDecision(
        verdict=Decision.NEEDS_REVIEW,
        authority=RESCAN_REQUIRED_AUTHORITY,
        reasons=[
            RESCAN_NEEDED,
            *_gate_reasons(warning_gates),
            *(baseline_review_reasons or ()),
            *(extra_review_reasons or ()),
        ],
    )
