"""
Scoring Engine Module

THE SINGLE SOURCE OF TRUTH for extension risk scoring.

This module provides the main ScoringEngine class that orchestrates:
1. Signal normalization to severity [0,1] + confidence [0,1]
2. Layer score calculation (Security, Privacy, Governance)
3. Hard gate evaluation (can override scores)
4. Complete result generation with explanations

Mathematical Foundation:
    Layer Risk: R = Σ(w_i × c_i × s_i) / Σ(w_i × c_i)
    Layer Score: score = round(100 × (1 - R))
    Overall Score: weighted average of layer scores

Where:
    w_i = weight of factor i
    c_i = confidence in factor i [0,1]
    s_i = severity of factor i [0,1]
"""

import logging
import json
from datetime import datetime
from typing import Any, Dict, List, Optional, Sequence, Tuple

from extension_shield.governance.signal_pack import SignalPack
from extension_shield.scoring.gates import (
    GateResult,
    HardGates,
    GateConfig,
    get_hard_gate_summary,
)
from extension_shield.scoring.models import (
    Decision,
    FactorScore,
    LayerScore,
    RiskLevel,
    ScoringResult,
)
from extension_shield.scoring.normalizers import (
    SIGNAL_UNAVAILABLE,
    normalize_security_factors,
    normalize_privacy_factors,
)
from extension_shield.scoring.weights import (
    DEFAULT_PRESET,
    WeightPreset,
    get_weight_preset,
    GovernanceFactors,
    GOVERNANCE_WEIGHTS_V1,
    SecurityFactors,
)
from extension_shield.scoring.explain import (
    ExplanationPayload,
    ExplanationBuilder,
    FactorExplanation,
    LayerExplanation,
)
from extension_shield.scoring.coverage import (
    INSUFFICIENT_DATA_REASON,
    SAST_FAILED_REASON,
    SAST_MISSING_CAPPED_REASON,
    SAST_MISSING_REASON,
    evaluate_coverage,
)
from extension_shield.scoring.decision import (
    ALLOW_SCOPE_NOTE,
    FinalDecision,
    _gate_reasons,
)


logger = logging.getLogger(__name__)


# Overall score is capped into the review band when analysis coverage is too low
# to clear an extension as safe (no SAST or network signals, or code that static
# analysis did not fully cover).
INSUFFICIENT_DATA_SCORE_CAP = 65


# Security factors that describe what the package does, as opposed to what its
# store listing says about it.
_BEHAVIOR_SECURITY_FACTORS = frozenset(
    {SecurityFactors.SAST, SecurityFactors.OBFUSCATION, SecurityFactors.MANIFEST}
)


# =============================================================================
# DEPRECATED WEIGHTED DECISION
# =============================================================================
# The score-threshold chain that decided verdicts before the decision table
# (ADR 0006). It no longer decides any served verdict: it fills the deprecated
# `decision`, `reasons` and `decision_authority` fields of the scoring result,
# and the evidence-bundle tooling uses it to replay bundles captured while it
# decided. It goes with the engine (phase 7.6).


class DecisionPolicy:
    """Thresholds of the deprecated weighted decision."""

    # Score below which the security or overall score forces BLOCK.
    BLOCK_SCORE: int = 30
    # Score below which the security or overall score forces NEEDS_REVIEW.
    REVIEW_SCORE: int = 75
    # Overall confidence below which an otherwise-ALLOW is downgraded to review.
    LOW_CONFIDENCE: float = 0.5


def _weighted_decision(
    *,
    overall_score: int,
    security_score: int,
    blocking_gates: Sequence[Any] = (),
    warning_gates: Sequence[Any] = (),
    overall_confidence: float = 1.0,
    insufficient_data: bool = False,
    extra_review_reasons: Optional[Sequence[str]] = None,
    baseline_block_reasons: Optional[Sequence[str]] = None,
    baseline_review_reasons: Optional[Sequence[str]] = None,
    policy: type[DecisionPolicy] = DecisionPolicy,
) -> FinalDecision:
    """The weighted-score chain, as resolve() ran it before phase 7.1.

    Rungs: baseline governance block, hard gate block, score thresholds (with
    warning gates and review reasons), insufficient data, low confidence, pass.
    The engine passes no rule results; the baseline rungs are for the tooling.
    """
    if baseline_block_reasons:
        return FinalDecision(
            verdict=Decision.BLOCK,
            authority="baseline_governance",
            reasons=list(baseline_block_reasons)[:4],
        )
    if blocking_gates:
        return FinalDecision(
            verdict=Decision.BLOCK,
            authority="hard_gate",
            reasons=_gate_reasons(blocking_gates) or ["Hard security/privacy gate triggered"],
        )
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

    return FinalDecision(
        verdict=Decision.ALLOW,
        authority="score_pass",
        reasons=[
            f"No blocking issue in the checks performed. Overall score: {overall_score}/100",
            ALLOW_SCOPE_NOTE,
        ],
    )


# =============================================================================
# SCORING ENGINE
# =============================================================================


class ScoringEngine:
    """
    Unified scoring engine - THE SINGLE SOURCE OF TRUTH.

    Architecture:
    1. Normalize signals to severity [0,1] + confidence [0,1]
    2. Apply weights within each layer
    3. Combine via: R = Σ(w_i × c_i × s_i) / Σ(w_i × c_i)
    4. Score = round(100 × (1 - R))
    5. Evaluate hard gates (can override score)
    6. Return complete result with explanation

    Usage:
        engine = ScoringEngine()
        result = engine.calculate_scores(signal_pack, manifest)

        # Access scores
        print(result.overall_score)
        print(result.decision)

        # Get explanation
        explanation = engine.get_explanation()
    """

    # Bumped 2.0.0 -> 2.1.0 for the SAST/governance recalibration (over-broad
    # CRITICAL/ERROR rule downgrades, CRITICAL_SAST corroboration, restricted-
    # permission gate rework). Older scoring versions are replayed on reads.
    # Bumped 2.1.0 -> 2.1.1: privacy-policy absence is no longer scored by the
    # Security/Webstore factor (it was a double-count); Governance/DisclosureAlignment
    # is now the sole scored owner. See docs/adr/0002-scoring-layer-ownership.md.
    # Bumped 2.1.1 -> 2.1.2: bare broad-host access is no longer scored by the
    # Security/Manifest factor (it was an unconditional double-count);
    # Privacy/PermissionCombos is now the sole scored owner. Compound broad-host
    # uses (CaptureSignals, NetworkExfil, DisclosureAlignment)
    # are unchanged. See docs/adr/0002-scoring-layer-ownership.md.
    # Bumped 2.1.2 -> 2.1.3: bare ToS prohibited-permission declaration
    # (debugger/proxy/nativeMessaging) is no longer scored by the
    # Governance/ToSViolations factor (it was a double-count with the
    # TOS_VIOLATION gate, which is unchanged and remains the sole WARN/BLOCK
    # authority for this signal); the factor still emits prohibited_perm:{perm}
    # as evidence/context. See docs/adr/0002-scoring-layer-ownership.md.
    # 2.2.0 adds the independent scoring preset.
    # 2.3.0 replaces the network coverage cap with package code coverage (ADR 0002 §5).
    # 2.3.1 requires coverage from code inventory v2 (inline HTML code, script
    # references with any extension); older coverage needs a rescan.
    # 2.3.2 requires code inventory v3 (unreadable files and ambiguous archive
    # entries are unaccounted code). See ADR 0005 §1.4 before lowering it.
    # 2.4.0 starts the factor corrections: an MV3 manifest that leaves the CSP key
    # out is no longer penalised.
    # 2.4.1: activeTab is not a capture permission, and an unknown privacy policy
    # is no longer scored as a missing one.
    # 2.4.2: listing context (update age, rating) no longer makes a benign claim
    # count as a purpose mismatch in Governance/Consistency.
    # 2.4.3: NetworkExfil matches known domains by host, not by substring.
    # 2.4.4: install count no longer lowers the Obfuscation confidence.
    # 2.4.5 requires code inventory v4 (an archive inside the package is
    # unaccounted code); coverage recorded by an older inventory needs a rescan.
    # 2.4.6: ChromeStats scores only the provider risk assessment, with confidence
    # set by whether it describes the scanned version.
    # 2.4.7: protected-service and processor domains match as hosts, not substrings.
    # 2.4.8: a factor with nothing to measure is left out of its layer score
    # instead of counting as a clean result.
    # 2.4.9: b2clogin.com (generic Azure AD B2C sign-in) is no longer a protected service.
    # 2.4.10: the remote-script rule needs a visibly remote src; a packaged file
    # loaded through runtime.getURL, eval and new Function no longer match it.
    # 2.4.11: a HIGH finding blocks by the rule that produced it, not by words
    # found in its message or in the scanned code.
    # 2.4.12: a read and a send pair into a block only when found in the same file.
    # 2.4.18: a read and a send pair into a block only when close together in the file.
    # 2.4.19 requires code inventory v6 (a computed script path is covered when
    # its fixed parts leave it only packaged scripts to name); coverage recorded
    # by an older inventory needs a rescan.
    # 2.4.20 requires code inventory v7 (a packaged file of any name whose text
    # could run as a script is code); coverage recorded by an older inventory
    # needs a rescan.
    VERSION = "2.4.20"

    def __init__(
        self,
        weights_version: str = DEFAULT_PRESET,
        gate_config: Optional[GateConfig] = None,
    ):
        """
        Initialize ScoringEngine with weight preset and gate configuration.

        Args:
            weights_version: Version of weight preset to use (e.g., "v2")
            gate_config: Optional custom gate configuration
        """
        self.weights_version = DEFAULT_PRESET if weights_version == "v1" else weights_version
        self.weights = get_weight_preset(self.weights_version)
        self.gates = HardGates(gate_config)

        # Cache for last computation (for explanation generation)
        self._last_result: Optional[ScoringResult] = None
        self._last_explanation: Optional[ExplanationPayload] = None
        self._last_gate_results: Optional[List[GateResult]] = None

        logger.debug(
            "ScoringEngine initialized: version=%s, weights=%s",
            self.VERSION,
            self.weights_version,
        )

    def calculate_scores(
        self,
        signal_pack: SignalPack,
        manifest: Optional[Dict[str, Any]] = None,
        user_count: Optional[int] = None,
        permissions_analysis: Optional[Dict[str, Any]] = None,
        *,
        as_of: Optional[datetime] = None,
        gate_results: Optional[List[GateResult]] = None,
    ) -> ScoringResult:
        """
        Main entry point - calculates all scores.

        This is THE SINGLE SOURCE OF TRUTH for extension scoring.
        All consumers (API, CLI, MCP, governance) should use this method.

        Args:
            signal_pack: Layer 0 SignalPack with normalized signals
            manifest: Optional manifest data for context
            user_count: Optional user count for popularity-based confidence adjustment
            permissions_analysis: Optional raw permissions analysis data
            gate_results: Hard gate results already evaluated for this signal pack
                and manifest; evaluated here when not given

        Returns:
            ScoringResult with:
            - security_score: 0-100
            - privacy_score: 0-100
            - governance_score: 0-100
            - overall_score: weighted average
            - decision: ALLOW/NEEDS_REVIEW/BLOCK
            - reasons: list of decision reasons
            - explanation: full breakdown
        """
        manifest = manifest or {}
        scan_id = signal_pack.scan_id
        extension_id = signal_pack.extension_id or "unknown"

        logger.info(
            "Calculating scores: scan_id=%s, extension_id=%s",
            scan_id,
            extension_id,
        )

        # =====================================================================
        # STEP 1: Normalize all signals to factors
        # =====================================================================

        # Security factors
        security_factors = normalize_security_factors(
            sast=signal_pack.sast,
            entropy=signal_pack.entropy,
            manifest=manifest,
            perms=signal_pack.permissions,
            chromestats=signal_pack.chromestats,
            webstore_stats=signal_pack.webstore_stats,
            user_count=user_count,
            as_of=as_of,
        )
        # Privacy factors (use network signal pack for exfiltration analysis)
        privacy_factors = normalize_privacy_factors(
            perms=signal_pack.permissions,
            network=signal_pack.network,
            manifest=manifest,
            permissions_analysis=permissions_analysis,
        )

        # Governance factors (simpler - based on policy compliance)
        governance_factors = self._compute_governance_factors(
            signal_pack=signal_pack,
            manifest=manifest,
            security_factors=security_factors,
            privacy_factors=privacy_factors,
        )

        # =====================================================================
        # STEP 2: Calculate layer scores using confidence-weighted formula
        # =====================================================================

        security_score, security_risk = self._calculate_layer_score(
            security_factors,
            self.weights.security_weights,
        )

        privacy_score, privacy_risk = self._calculate_layer_score(
            privacy_factors,
            self.weights.privacy_weights,
        )

        governance_score, governance_risk = self._calculate_layer_score(
            governance_factors,
            self.weights.governance_weights,
        )

        # Build LayerScore objects (using adjusted scores after gate penalties)
        security_layer = LayerScore(
            layer_name="security",
            score=security_score,  # This is now the adjusted score
            risk=round(security_risk, 4),
            factors=security_factors,
        )

        privacy_layer = LayerScore(
            layer_name="privacy",
            score=privacy_score,  # This is now the adjusted score
            risk=round(privacy_risk, 4),
            factors=privacy_factors,
        )

        governance_layer = LayerScore(
            layer_name="governance",
            score=governance_score,  # This is now the adjusted score
            risk=round(governance_risk, 4),
            factors=governance_factors,
        )

        # =====================================================================
        # STEP 3: Evaluate hard gates (before calculating overall score)
        # =====================================================================

        layer_weights = self.weights.layer_weights
        base_overall = round(
            security_score * layer_weights.get("security", 0.34)
            + privacy_score * layer_weights.get("privacy", 0.33)
            + governance_score * layer_weights.get("governance", 0.33)
        )

        # The gates read only the signal pack and the manifest. A caller that has
        # already evaluated them (the decision table needs them too) passes them in.
        if gate_results is None:
            gate_results = self.gates.evaluate_all(signal_pack, manifest)
        else:
            gate_results = list(gate_results)
        self._last_gate_results = gate_results

        # STEP 3.1: Incorporate hard gate penalties into layer scores
        # Hard gates should affect the numeric scores, not just trigger decisions
        security_score, privacy_score, governance_score = self._apply_gate_penalties(
            security_score, privacy_score, governance_score, gate_results
        )

        overall_after_gates = round(
            security_score * layer_weights.get("security", 0.34)
            + privacy_score * layer_weights.get("privacy", 0.33)
            + governance_score * layer_weights.get("governance", 0.33)
        )
        gate_penalty = base_overall - overall_after_gates
        gate_reasons_list: List[str] = []
        for g in gate_results:
            if g.triggered and g.reasons:
                gate_reasons_list.extend(g.reasons[:2])

        # Rebuild LayerScore objects so .score and .risk stay consistent.
        # risk = 1 - score/100  (the inverse relationship defined by the formula)
        security_layer = LayerScore(
            layer_name="security",
            score=security_score,
            risk=round(1.0 - security_score / 100.0, 4),
            factors=security_layer.factors,
        )
        privacy_layer = LayerScore(
            layer_name="privacy",
            score=privacy_score,
            risk=round(1.0 - privacy_score / 100.0, 4),
            factors=privacy_layer.factors,
        )
        governance_layer = LayerScore(
            layer_name="governance",
            score=governance_score,
            risk=round(1.0 - governance_score / 100.0, 4),
            factors=governance_layer.factors,
        )

        # =====================================================================
        # STEP 4: Calculate overall score (weighted average of layers)
        # AFTER gate penalties are applied
        # =====================================================================

        overall_score = overall_after_gates

        # ---------------------------------------------------------------------
        # Overall confidence (P1.2): layer-weighted average of layer confidences.
        # NEVER defaults to 1.0 - empty/low-coverage scans must show low confidence.
        # ---------------------------------------------------------------------
        overall_confidence = round(
            security_layer.confidence * layer_weights.get("security", 0.34)
            + privacy_layer.confidence * layer_weights.get("privacy", 0.33)
            + governance_layer.confidence * layer_weights.get("governance", 0.33),
            3,
        )

        # ---------------------------------------------------------------------
        # Coverage sanity caps. The coverage facts come from the signal pack
        # (scoring/coverage.py); only the caps and their wording live here.
        # ---------------------------------------------------------------------
        coverage = evaluate_coverage(signal_pack)
        extra_review_reasons: List[str] = []
        coverage_cap_applied = False
        coverage_cap_reason: Optional[str] = None

        # Broad insufficient-data detection (P1.3): when NONE of the substantive
        # code/threat analyzers produced coverage, manifest/permission metadata
        # alone cannot clear an extension as safe. A zero-data extension must not
        # look like a confident 80/100. Cap into the review band and force review.
        insufficient_data = coverage.insufficient_data
        insufficient_data_reason: Optional[str] = None

        if insufficient_data:
            insufficient_data_reason = INSUFFICIENT_DATA_REASON
            if overall_score > INSUFFICIENT_DATA_SCORE_CAP:
                overall_score = INSUFFICIENT_DATA_SCORE_CAP
            extra_review_reasons.append(insufficient_data_reason)
        elif coverage.sast_missing:
            # SAST-only coverage gap (other analyzers present). The cap only lowers
            # scores above 80, but the coverage flag + review reason MUST be emitted
            # for EVERY SAST-missing scan (even when the score is already <= 80) so
            # the UI can honestly surface "Partial coverage" instead of "Full
            # coverage". A missing code analyzer must never render as a confident,
            # fully-covered result. (Recent-scans trust fix.)
            if overall_score > 80:
                overall_score = 80
                coverage_cap_reason = SAST_MISSING_CAPPED_REASON
            else:
                coverage_cap_reason = SAST_MISSING_REASON
            coverage_cap_applied = True
            extra_review_reasons.append(coverage_cap_reason)
        elif coverage.partial_reason:
            # ALLOW rests on static analysis alone (ADR 0002, 2026-12 exception), so
            # it needs every code file in the package analyzed. Partial or unrecorded
            # coverage stays in the review band.
            if overall_score > INSUFFICIENT_DATA_SCORE_CAP:
                overall_score = INSUFFICIENT_DATA_SCORE_CAP
            coverage_cap_applied = True
            coverage_cap_reason = coverage.partial_reason
            extra_review_reasons.append(coverage_cap_reason)

        # SAST scan failure (D2): a Semgrep crash/timeout means the primary code
        # analyzer did not run to completion. Its absence of findings is NOT
        # evidence of safety, so cap into the review band and force NEEDS_REVIEW
        # regardless of the other layers. This is independent of the coverage
        # branches above (a failed scan can still report files_scanned > 0).
        if coverage.scan_failed:
            if overall_score > INSUFFICIENT_DATA_SCORE_CAP:
                overall_score = INSUFFICIENT_DATA_SCORE_CAP
            coverage_cap_applied = True
            coverage_cap_reason = SAST_FAILED_REASON
            extra_review_reasons.append(coverage_cap_reason)

        logger.debug(
            "Layer scores (after gate penalties): security=%d, privacy=%d, "
            "governance=%d, overall=%d, confidence=%.2f",
            security_score,
            privacy_score,
            governance_score,
            overall_score,
            overall_confidence,
        )

        # =====================================================================
        # STEP 5: Get gate results for decision making
        # =====================================================================

        blocking_gates = self.gates.get_blocking_gates(gate_results)
        warning_gates = self.gates.get_warning_gates(gate_results)

        triggered_gate_ids = [g.gate_id for g in blocking_gates + warning_gates]

        if blocking_gates:
            logger.info(
                "Hard gates triggered BLOCK: %s",
                [g.gate_id for g in blocking_gates],
            )

        # =====================================================================
        # STEP 6: Deprecated weighted decision. Fills the scoring result's
        # deprecated decision fields; the decision table decides the verdict.
        # =====================================================================

        final = _weighted_decision(
            overall_score=overall_score,
            security_score=security_score,
            blocking_gates=blocking_gates,
            warning_gates=warning_gates,
            overall_confidence=overall_confidence,
            insufficient_data=insufficient_data,
            extra_review_reasons=extra_review_reasons,
        )
        decision = final.verdict
        reasons = list(final.reasons)

        # =====================================================================
        # STEP 7: Build final result
        # =====================================================================

        result = ScoringResult(
            scan_id=scan_id,
            extension_id=extension_id,
            security_score=security_score,
            privacy_score=privacy_score,
            governance_score=governance_score,
            overall_score=overall_score,
            decision=decision,
            reasons=reasons,
            explanation=self._build_summary(
                decision=decision,
                overall_score=overall_score,
                security_layer=security_layer,
                privacy_layer=privacy_layer,
                governance_layer=governance_layer,
                triggered_gate_ids=triggered_gate_ids,
            ),
            security_layer=security_layer,
            privacy_layer=privacy_layer,
            governance_layer=governance_layer,
            hard_gates_triggered=triggered_gate_ids,
            scoring_version=self.VERSION,
            base_overall=base_overall,
            gate_penalty=gate_penalty,
            gate_reasons=gate_reasons_list or None,
            coverage_cap_applied=coverage_cap_applied,
            coverage_cap_reason=coverage_cap_reason,
            coverage_review_reasons=extra_review_reasons,
            overall_confidence=overall_confidence,
            insufficient_data=insufficient_data,
            insufficient_data_reason=insufficient_data_reason,
            decision_authority=final.authority,
        )

        # Cache for explanation generation
        self._last_result = result
        self._last_explanation = self._build_explanation(
            result=result,
            security_factors=security_factors,
            privacy_factors=privacy_factors,
            governance_factors=governance_factors,
            gate_results=gate_results,
        )

        logger.info(
            "Scoring complete: overall=%d, decision=%s, gates_triggered=%d",
            overall_score,
            decision.value,
            len(triggered_gate_ids),
        )

        return result

    def _calculate_layer_score(
        self,
        factors: List[FactorScore],
        weights: Dict[str, float],
    ) -> Tuple[int, float]:
        """
        Calculate layer score using confidence-weighted formula.

        Formula:
            R = Σ(w_i × c_i × s_i) / Σ(w_i × c_i)
            Score = round(100 × (1 - R))

        Where:
            w_i = weight of factor i
            c_i = confidence in factor i [0,1]
            s_i = severity of factor i [0,1]

        Factors flagged ``signal_unavailable`` are left out of both sums.

        Edge case: if Σ(w_i × c_i) == 0, return score=100 (no risk)

        Args:
            factors: List of FactorScore objects
            weights: Weight dictionary for the layer

        Returns:
            Tuple of (score: int [0-100], risk: float [0-1])
        """
        if not factors:
            return 100, 0.0

        # Calculate weighted sums
        weighted_risk_sum = 0.0
        weighted_confidence_sum = 0.0

        for factor in factors:
            if SIGNAL_UNAVAILABLE in factor.flags:
                continue  # nothing was measured; see normalizers.SIGNAL_UNAVAILABLE
            w = weights.get(factor.name, factor.weight)
            c = factor.confidence
            s = factor.severity

            weighted_risk_sum += w * c * s
            weighted_confidence_sum += w * c

        # Handle edge case: no confidence-weighted data
        if weighted_confidence_sum == 0:
            return 100, 0.0

        # Calculate risk ratio
        risk = weighted_risk_sum / weighted_confidence_sum

        # Clamp to [0, 1]
        risk = max(0.0, min(1.0, risk))

        # Convert to score (invert: low risk = high score)
        score = round(100 * (1 - risk))

        return score, risk

    def _compute_governance_factors(
        self,
        signal_pack: SignalPack,
        manifest: Dict[str, Any],
        security_factors: List[FactorScore],
        privacy_factors: List[FactorScore],
    ) -> List[FactorScore]:
        """
        Compute governance layer factors.

        Governance factors assess policy compliance and behavioral consistency:
        - ToS violations (based on prohibited behaviors)
        - Consistency (claimed purpose vs actual behavior)
        - Disclosure alignment (privacy policy vs data collection)

        Args:
            signal_pack: SignalPack with normalized signals
            manifest: Manifest data
            security_factors: Already computed security factors
            privacy_factors: Already computed privacy factors

        Returns:
            List of governance FactorScore objects
        """
        factors: List[FactorScore] = []

        # Factor 1: ToS Violations
        # Check for explicit policy violations
        tos_severity = 0.0
        tos_flags: List[str] = []

        # Check for prohibited permissions (from gate logic). Bare declaration is
        # evidence/context only here — the TOS_VIOLATION gate (gates.py) is the
        # sole scored owner of this WARN/BLOCK signal, so this factor must not
        # double-penalize the same raw permission set. See ADR 0002 (PR-3c,
        # scoring_version 2.1.3): flags are kept for evidence, severity is not.
        prohibited = {"debugger", "proxy", "nativeMessaging"}
        found_prohibited = prohibited.intersection(set(signal_pack.permissions.api_permissions))
        if found_prohibited:
            tos_flags.extend([f"prohibited_perm:{p}" for p in found_prohibited])

        # Travel-docs / visa portal ToS automation risk (deterministic)
        # If an extension targets protected visa scheduling portals and can inject scripts
        # or capture screens, treat as a severe governance/compliance concern.
        try:
            from extension_shield.scoring.gates import (
                domains_in,
                TRAVEL_DOCS_PROTECTED_DOMAINS,
                VISA_SLOT_ECOSYSTEM_DOMAINS,
            )

            host_patterns = (signal_pack.permissions.host_permissions or []) + (
                signal_pack.permissions.api_permissions or []
            )
            host_text = " ".join([str(x).lower() for x in host_patterns if isinstance(x, str)])
            protected_hit = bool(domains_in(host_text, TRAVEL_DOCS_PROTECTED_DOMAINS))

            manifest_text = (
                json.dumps(manifest or {}, sort_keys=True, ensure_ascii=True).lower()
                if isinstance(manifest, dict)
                else ""
            )
            protected_hit = protected_hit or bool(
                domains_in(manifest_text, TRAVEL_DOCS_PROTECTED_DOMAINS)
            )

            has_injection_capability = any(
                p in (signal_pack.permissions.api_permissions or [])
                for p in ["scripting", "webRequest", "webRequestBlocking", "declarativeNetRequest"]
            ) or bool(manifest.get("content_scripts"))

            has_capture_capability = any(
                p in (signal_pack.permissions.api_permissions or [])
                for p in ["tabCapture", "desktopCapture"]
            )

            ecosystem_hit = bool(domains_in(manifest_text, VISA_SLOT_ECOSYSTEM_DOMAINS))
            if protected_hit and (
                has_injection_capability or has_capture_capability or ecosystem_hit
            ):
                tos_severity = max(tos_severity, 0.9)
                tos_flags.append("travel_docs_tos_automation_risk")
                if ecosystem_hit:
                    tos_flags.append("travel_docs_third_party_processor_risk")
        except Exception:
            logger.debug("Travel-docs ToS heuristic failed", exc_info=True)

        tos_severity = min(1.0, tos_severity)

        factors.append(
            FactorScore(
                name=GovernanceFactors.TOS_VIOLATIONS,
                severity=round(tos_severity, 4),
                confidence=0.9,
                weight=GOVERNANCE_WEIGHTS_V1[GovernanceFactors.TOS_VIOLATIONS],
                evidence_ids=[f"tos:{f}" for f in tos_flags[:3]],
                details={"violations": tos_flags},
                flags=tos_flags,
            )
        )

        # Factor 2: Consistency
        # Check if claimed purpose matches actual behavior
        consistency_severity = 0.0
        consistency_flags: List[str] = []

        name = manifest.get("name", "").lower()
        desc = manifest.get("description", "").lower()

        # Benign claims that shouldn't have risky behavior
        benign_claims = ["theme", "color", "font", "wallpaper", "new tab"]
        is_benign_claimed = any(claim in name or claim in desc for claim in benign_claims)

        # Check for inconsistency
        # "Risky behavior" means what the package does. Listing context (update
        # age, rating, install history) is scored in its own factors and must not
        # also turn a benign claim into a mismatch.
        has_high_security_risk = any(
            f.severity > 0.5 for f in security_factors if f.name in _BEHAVIOR_SECURITY_FACTORS
        )
        has_high_privacy_risk = any(f.severity > 0.5 for f in privacy_factors)

        if is_benign_claimed and (has_high_security_risk or has_high_privacy_risk):
            consistency_severity = 0.6
            consistency_flags.append("benign_claim_risky_behavior")

        # Check for network access on offline-claimed extensions
        if "offline" in desc and signal_pack.permissions.has_broad_host_access:
            consistency_severity = max(consistency_severity, 0.4)
            consistency_flags.append("offline_claim_network_access")

        factors.append(
            FactorScore(
                name=GovernanceFactors.CONSISTENCY,
                severity=round(consistency_severity, 4),
                confidence=0.8,
                weight=GOVERNANCE_WEIGHTS_V1[GovernanceFactors.CONSISTENCY],
                evidence_ids=[f"consistency:{f}" for f in consistency_flags[:3]],
                details={
                    "is_benign_claimed": is_benign_claimed,
                    "has_high_security_risk": has_high_security_risk,
                    "has_high_privacy_risk": has_high_privacy_risk,
                },
                flags=consistency_flags,
            )
        )

        # Factor 3: Disclosure Alignment
        # Check if privacy practices are disclosed
        disclosure_severity = 0.0
        disclosure_flags: List[str] = []

        has_privacy_policy = signal_pack.webstore_stats.has_privacy_policy
        has_data_collection = len(signal_pack.permissions.high_risk_permissions) > 0
        has_network = signal_pack.permissions.has_broad_host_access

        # Missing privacy policy with data collection = disclosure issue. Only a
        # listing that was read and links no policy counts as missing; with no
        # listing the answer is unknown and nothing is asserted.
        if has_privacy_policy is False:
            if has_data_collection:
                disclosure_severity = 0.5
                disclosure_flags.append("no_privacy_policy_with_data_collection")
            elif has_network:
                disclosure_severity = 0.3
                disclosure_flags.append("no_privacy_policy_with_network")

        factors.append(
            FactorScore(
                name=GovernanceFactors.DISCLOSURE_ALIGNMENT,
                severity=round(disclosure_severity, 4),
                confidence=0.85 if has_privacy_policy is not None else 0.4,
                weight=GOVERNANCE_WEIGHTS_V1[GovernanceFactors.DISCLOSURE_ALIGNMENT],
                evidence_ids=[f"disclosure:{f}" for f in disclosure_flags[:3]],
                details={
                    "has_privacy_policy": has_privacy_policy,
                    "has_data_collection": has_data_collection,
                    "has_network": has_network,
                },
                flags=disclosure_flags or (
                    [SIGNAL_UNAVAILABLE] if has_privacy_policy is None else []
                ),
            )
        )

        return factors

    def _apply_gate_penalties(
        self,
        security_score: int,
        privacy_score: int,
        governance_score: int,
        gate_results: List[GateResult],
    ) -> Tuple[int, int, int]:
        """
        Apply hard gate penalties to layer scores.

        Hard gates that trigger should significantly penalize the corresponding layer score.
        This ensures that gate findings are reflected in both decisions AND numeric scores.

        Args:
            security_score: Original security score
            privacy_score: Original privacy score
            governance_score: Original governance score
            gate_results: Results from hard gate evaluation

        Returns:
            Tuple of (adjusted_security_score, adjusted_privacy_score, adjusted_governance_score)
        """
        # Gate penalty mappings (gate_id -> (layer, penalty))
        # BLOCK gates get higher penalty than WARN gates
        gate_penalties = {
            "CRITICAL_SAST": ("security", 50),  # BLOCK gate
            "TOS_VIOLATION": ("governance", 60),  # BLOCK gate - severe governance issue
            "PURPOSE_MISMATCH": ("governance", 45),  # WARN/BLOCK gate - major consistency issue
            "SENSITIVE_EXFIL": ("privacy", 40),  # WARN gate
        }

        # Track penalties by layer
        security_penalty = 0
        privacy_penalty = 0
        governance_penalty = 0

        for gate_result in gate_results:
            if not gate_result.triggered:
                continue

            gate_config = gate_penalties.get(gate_result.gate_id)
            if not gate_config:
                continue

            layer, base_penalty = gate_config

            # Scale penalty based on gate decision severity and confidence
            penalty_multiplier = 1.0
            if gate_result.decision == "BLOCK":
                penalty_multiplier = 1.0  # Full penalty for BLOCK
            elif gate_result.decision == "WARN":
                penalty_multiplier = 0.7  # Reduced penalty for WARN

            # Apply confidence scaling
            adjusted_penalty = int(base_penalty * penalty_multiplier * gate_result.confidence)

            # Apply penalty to appropriate layer
            if layer == "security":
                security_penalty = max(security_penalty, adjusted_penalty)
            elif layer == "privacy":
                privacy_penalty = max(privacy_penalty, adjusted_penalty)
            elif layer == "governance":
                governance_penalty = max(governance_penalty, adjusted_penalty)

        # Apply penalties (ensure scores don't go below 0)
        adjusted_security = max(0, security_score - security_penalty)
        adjusted_privacy = max(0, privacy_score - privacy_penalty)
        adjusted_governance = max(0, governance_score - governance_penalty)

        # Log penalties for debugging
        if security_penalty > 0 or privacy_penalty > 0 or governance_penalty > 0:
            logger.info(
                "Applied gate penalties: security %d->%d (-%d), privacy %d->%d (-%d), governance %d->%d (-%d)",
                security_score,
                adjusted_security,
                security_penalty,
                privacy_score,
                adjusted_privacy,
                privacy_penalty,
                governance_score,
                adjusted_governance,
                governance_penalty,
            )

        return adjusted_security, adjusted_privacy, adjusted_governance

    def _build_summary(
        self,
        decision: Decision,
        overall_score: int,
        security_layer: LayerScore,
        privacy_layer: LayerScore,
        governance_layer: LayerScore,
        triggered_gate_ids: List[str],
    ) -> str:
        """Build human-readable summary string."""
        parts = [
            f"Overall: {overall_score}/100 ({decision.value})",
            f"Security: {security_layer.score}/100",
            f"Privacy: {privacy_layer.score}/100",
            f"Governance: {governance_layer.score}/100",
        ]

        if triggered_gate_ids:
            parts.append(f"Gates triggered: {', '.join(triggered_gate_ids)}")

        # Identify top risk factors
        all_factors = security_layer.factors + privacy_layer.factors + governance_layer.factors
        high_risk = [f for f in all_factors if f.severity >= 0.4 and f.confidence >= 0.6]

        if high_risk:
            sorted_factors = sorted(high_risk, key=lambda f: f.contribution, reverse=True)
            top_names = [f.name for f in sorted_factors[:3]]
            parts.append(f"Key factors: {', '.join(top_names)}")

        return " | ".join(parts)

    def _build_explanation(
        self,
        result: ScoringResult,
        security_factors: List[FactorScore],
        privacy_factors: List[FactorScore],
        governance_factors: List[FactorScore],
        gate_results: List[GateResult],
    ) -> ExplanationPayload:
        """
        Build complete explanation payload using ExplanationBuilder.

        Delegates to the ExplanationBuilder for consistent explanation generation.
        """
        builder = ExplanationBuilder(
            scoring_version=self.VERSION,
            weights_version=self.weights_version,
        )
        return builder.build_from_result(result, gate_results)

    def get_last_result(self) -> Optional[ScoringResult]:
        """Get the last computed ScoringResult."""
        return self._last_result

    def get_explanation(self) -> Optional[ExplanationPayload]:
        """
        Get the explanation payload for the last computation.

        Returns:
            ExplanationPayload if calculate_scores was called, None otherwise
        """
        return self._last_explanation

    def get_gate_results(self) -> Optional[List[GateResult]]:
        """Get the gate results from the last computation."""
        return self._last_gate_results


# =============================================================================
# CONVENIENCE FUNCTIONS
# =============================================================================


def get_score_explanation(
    signal_pack: SignalPack,
    manifest: Optional[Dict[str, Any]] = None,
    user_count: Optional[int] = None,
    weights_version: str = DEFAULT_PRESET,
) -> Tuple[ScoringResult, ExplanationPayload]:
    """
    Calculate scores and return both result and explanation.

    Args:
        signal_pack: Layer 0 SignalPack
        manifest: Optional manifest data
        user_count: Optional user count
        weights_version: Weight preset version

    Returns:
        Tuple of (ScoringResult, ExplanationPayload)
    """
    engine = ScoringEngine(weights_version=weights_version)
    result = engine.calculate_scores(
        signal_pack=signal_pack,
        manifest=manifest,
        user_count=user_count,
    )
    explanation = engine.get_explanation()
    return result, explanation
