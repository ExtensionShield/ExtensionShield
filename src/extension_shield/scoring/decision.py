"""
Decision Authority - THE single source of truth for the final verdict.

Every consumer (scoring engine, governance node, hard-gate convenience helpers)
must derive its verdict from :func:`resolve` so there is exactly one precedence
chain in the system.

Precedence chain (highest authority first):

    1. org_block            - explicit organization blocklist            -> BLOCK
    2. org_allow_exception  - explicit organization allow exception      -> ALLOW
    3. baseline_governance  - baseline governance rulepack BLOCK         -> BLOCK
    4. hard_gate            - hard security/privacy gate BLOCK           -> BLOCK
    5. score_threshold      - score below BLOCK / REVIEW thresholds,
                              warning gates, or baseline review rules    -> BLOCK / NEEDS_REVIEW
    6. low_confidence       - insufficient coverage / low confidence
                              downgrades an otherwise-ALLOW to review    -> NEEDS_REVIEW
    7. score_pass           - everything cleared                         -> ALLOW

Table mode (ADR 0006 §7): given ``assessments``, the chain is the decision table
instead. Rows R1-R2 are the same organization overrides; then R3 a violation in
any dimension -> BLOCK, R4 a concern -> NEEDS_REVIEW, R5 incomplete required
coverage -> NEEDS_REVIEW, R6 -> ALLOW. No score, threshold or confidence is read.
The table is the verdict; the weighted-score chain runs beside it only in
practice mode (scoring/shadow.py) and fills deprecated score fields, until the
legacy cleanup removes it.

Notes:
- Rungs 1-2 are organization overrides. An explicit org ALLOW exception wins over
  every automated signal below it (that is the point of an exception); an explicit
  org BLOCK wins over everything.
- The low-confidence / insufficient-data rung can only *downgrade* a tentative
  ALLOW to NEEDS_REVIEW. It never upgrades a BLOCK back to ALLOW.
"""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Iterable, List, Optional, Sequence, Set, Tuple

from extension_shield.scoring.models import Decision


# =============================================================================
# SHARED THRESHOLD POLICY  (single source of truth - P1.4)
# =============================================================================

class DecisionPolicy:
    """Canonical decision thresholds shared by engine.py and gates.py.

    There must be exactly one of these. Do not redefine thresholds elsewhere.
    """

    # Score at/below which a layer or overall score forces BLOCK.
    BLOCK_SCORE: int = 30
    # Score below which a layer or overall score forces NEEDS_REVIEW.
    REVIEW_SCORE: int = 75
    # Overall confidence below which an otherwise-ALLOW is downgraded to review.
    LOW_CONFIDENCE: float = 0.5


# =============================================================================
# ORG POLICY (optional override inputs)
# =============================================================================

@dataclass(frozen=True)
class OrgPolicy:
    """Optional organization-level overrides.

    Defaults are empty, so when no org policy is supplied the chain reduces to
    the automated rungs (baseline governance -> hard gate -> score -> confidence).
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
    overall_score: Optional[int] = None,
    security_score: Optional[int] = None,
    privacy_score: Optional[int] = None,
    governance_score: Optional[int] = None,
    blocking_gates: Sequence[Any] = (),
    warning_gates: Sequence[Any] = (),
    overall_confidence: float = 1.0,
    insufficient_data: bool = False,
    extra_review_reasons: Optional[Sequence[str]] = None,
    baseline_block_reasons: Optional[Sequence[str]] = None,
    baseline_review_reasons: Optional[Sequence[str]] = None,
    org_policy: Optional[OrgPolicy] = None,
    policy: type[DecisionPolicy] = DecisionPolicy,
    assessments: Optional[Sequence[Any]] = None,
    policy_version: str = "",
) -> FinalDecision:
    """Resolve the final verdict from all signals using one precedence chain.

    Args:
        extension_id: Extension ID (for org policy lookups).
        overall_score / security_score / privacy_score / governance_score: [0-100].
        blocking_gates / warning_gates: hard-gate results (objects with ``.reasons``).
        overall_confidence: layer-weighted confidence [0,1].
        insufficient_data: True when analysis coverage is too low to clear as safe.
        extra_review_reasons: coverage-driven review reasons (e.g. SAST cap).
        baseline_block_reasons / baseline_review_reasons: governance rulepack verdicts.
        org_policy: optional organization overrides.
        assessments: table mode (ADR 0006). The three dimension assessments; every
            score, gate, rule, coverage and confidence input must then be left out,
            because the assessments already carry them.
        Baseline mode: no assessments and none of the four scores. Only the org,
            rule-block and gate-block rungs can decide; otherwise NEEDS_REVIEW with
            authority ``rescan_required`` and RESCAN_NEEDED first. No confidence
            input is read, and the result is never ALLOW.
        policy_version: table mode; recorded on the decision.

    Returns:
        FinalDecision with verdict, deciding authority, and reasons.
    """
    table = assessments is not None
    scores = (overall_score, security_score, privacy_score, governance_score)
    baseline = not table and all(v is None for v in scores)
    if baseline and overall_confidence != 1.0:
        raise ValueError("baseline mode reads no confidence input")
    if table and (
        any(v is not None for v in (overall_score, security_score, privacy_score, governance_score))
        or blocking_gates or warning_gates or extra_review_reasons
        or baseline_block_reasons or baseline_review_reasons
        or insufficient_data or overall_confidence != 1.0
    ):
        raise ValueError("table mode reads assessments only; scores and gates are not inputs")
    if not table and not baseline and (overall_score is None or security_score is None):
        raise TypeError("resolve() needs overall_score and security_score, or assessments")

    # Rung 1 / R1: explicit org BLOCK
    if org_policy is not None and org_policy.is_blocked(extension_id):
        return FinalDecision(
            verdict=Decision.BLOCK,
            authority="org_block",
            reasons=["Organization policy blocks this extension"],
            deciding_row="R1" if table else "",
            policy_version=policy_version,
            assessments=tuple(assessments or ()),
        )

    # Rung 2 / R2: explicit org ALLOW exception (overrides every automated rung below)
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

    # Rung 3: baseline governance BLOCK (rulepacks)
    if baseline_block_reasons:
        return FinalDecision(
            verdict=Decision.BLOCK,
            authority="baseline_governance",
            reasons=list(baseline_block_reasons)[:4],
        )

    # Rung 4: hard security/privacy gate BLOCK
    if blocking_gates:
        return FinalDecision(
            verdict=Decision.BLOCK,
            authority="hard_gate",
            reasons=_gate_reasons(blocking_gates) or ["Hard security/privacy gate triggered"],
        )

    if baseline:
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

    # Rung 5: scoring thresholds (BLOCK first, then accumulate review reasons)
    if security_score < policy.BLOCK_SCORE:
        return FinalDecision(
            verdict=Decision.BLOCK,
            authority="score_threshold",
            reasons=[f"Security score {security_score}/100 critically low"],
        )
    if overall_score < policy.BLOCK_SCORE:
        return FinalDecision(
            verdict=Decision.BLOCK,
            authority="score_threshold",
            reasons=[f"Overall score {overall_score}/100 critically low"],
        )

    review_reasons: List[str] = []
    review_reasons.extend(_gate_reasons(warning_gates))
    if baseline_review_reasons:
        review_reasons.extend(list(baseline_review_reasons))
    if extra_review_reasons:
        review_reasons.extend(list(extra_review_reasons))
    if security_score < policy.REVIEW_SCORE:
        review_reasons.append(f"Security score {security_score}/100 below threshold")
    if overall_score < policy.REVIEW_SCORE:
        review_reasons.append(f"Overall score {overall_score}/100 below threshold")

    if review_reasons:
        return FinalDecision(
            verdict=Decision.NEEDS_REVIEW,
            authority="score_threshold",
            reasons=review_reasons,
        )

    # Rung 6: low-confidence / insufficient-data override (only downgrades ALLOW)
    if insufficient_data:
        return FinalDecision(
            verdict=Decision.NEEDS_REVIEW,
            authority="insufficient_data",
            reasons=["Insufficient analysis coverage to clear this extension as safe"],
            insufficient_data=True,
        )
    if overall_confidence < policy.LOW_CONFIDENCE:
        return FinalDecision(
            verdict=Decision.NEEDS_REVIEW,
            authority="low_confidence",
            reasons=[
                f"Low scoring confidence ({overall_confidence:.0%}); manual review recommended"
            ],
            insufficient_data=True,
        )

    # Rung 7: all clear
    return FinalDecision(
        verdict=Decision.ALLOW,
        authority="score_pass",
        reasons=[
            f"No blocking issue in the checks performed. Overall score: {overall_score}/100",
            ALLOW_SCOPE_NOTE,
        ],
    )
