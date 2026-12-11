"""
Tests for the single Decision Authority (scoring.decision.resolve), and for the
deprecated weighted decision the scoring engine keeps for its score fields.

resolve() has two modes: table mode (tests/scoring/test_decision_table.py) and
baseline mode, below and in tests/scoring/test_resolve_baseline_mode.py. Neither
reads a score. The weighted-score chain (thresholds, insufficient data, low
confidence) now lives in scoring/engine.py and decides no served verdict.
"""

from extension_shield.governance.signal_pack import (
    NetworkSignalPack, SastSignalPack,
    SignalPack,

)
from extension_shield.scoring.decision import (
    RESCAN_NEEDED,
    FinalDecision,
    OrgPolicy,
    resolve,
)
from extension_shield.scoring.engine import DecisionPolicy, ScoringEngine, _weighted_decision
from extension_shield.scoring.models import Decision


class _Gate:
    """Minimal gate-like object with reasons (duck-typed)."""

    def __init__(self, *reasons):
        self.reasons = list(reasons)


EXT = "abcdefghijklmnopqrstuvwxyzabcdef"


# =============================================================================
# resolve(): organization rows and baseline mode
# =============================================================================

class TestPrecedenceChain:
    def test_org_block_wins_over_everything(self):
        final = resolve(
            extension_id=EXT,
            blocking_gates=[],
            org_policy=OrgPolicy(block_ids={EXT}),
        )
        assert final.verdict == Decision.BLOCK
        assert final.authority == "org_block"

    def test_org_allow_exception_overrides_gates_and_rules(self):
        # Even with a blocking gate and a rule block, an explicit org allow wins.
        final = resolve(
            extension_id=EXT,
            blocking_gates=[_Gate("malware")],
            baseline_block_reasons=["governance block"],
            org_policy=OrgPolicy(allow_ids={EXT}),
        )
        assert final.verdict == Decision.ALLOW
        assert final.authority == "org_allow_exception"

    def test_baseline_governance_block(self):
        final = resolve(
            extension_id=EXT,
            blocking_gates=[],
            baseline_block_reasons=["Undisclosed data exfiltration"],
        )
        assert final.verdict == Decision.BLOCK
        assert final.authority == "baseline_governance"

    def test_hard_gate_block(self):
        final = resolve(extension_id=EXT, blocking_gates=[_Gate("VT malware 9/70")])
        assert final.verdict == Decision.BLOCK
        assert final.authority == "hard_gate"
        assert "VT malware 9/70" in final.reasons

    def test_warning_gate_needs_review_and_a_rescan(self):
        final = resolve(
            extension_id=EXT,
            blocking_gates=[],
            warning_gates=[_Gate("sensitive exfil risk")],
        )
        assert final.verdict == Decision.NEEDS_REVIEW
        assert final.authority == "rescan_required"
        assert final.reasons[:2] == [RESCAN_NEEDED, "sensitive exfil risk"]

    def test_nothing_found_is_never_an_allow(self):
        final = resolve(extension_id=EXT)
        assert isinstance(final, FinalDecision)
        assert final.verdict == Decision.NEEDS_REVIEW
        assert final.authority == "rescan_required"
        assert final.insufficient_data is False


# =============================================================================
# The engine's deprecated weighted decision (fills the deprecated score fields)
# =============================================================================

class TestWeightedDecision:
    CLEAN = dict(overall_score=95, security_score=95, overall_confidence=0.9)

    def test_baseline_governance_block(self):
        final = _weighted_decision(**self.CLEAN, baseline_block_reasons=["Rule"])
        assert (final.verdict, final.authority) == (Decision.BLOCK, "baseline_governance")

    def test_hard_gate_block(self):
        final = _weighted_decision(**self.CLEAN, blocking_gates=[_Gate("VT malware 9/70")])
        assert (final.verdict, final.authority) == (Decision.BLOCK, "hard_gate")
        assert "VT malware 9/70" in final.reasons

    def test_score_threshold_block_uses_policy(self):
        final = _weighted_decision(overall_score=20, security_score=20, overall_confidence=0.9)
        assert final.verdict == Decision.BLOCK
        assert final.authority == "score_threshold"

    def test_warning_gate_needs_review(self):
        final = _weighted_decision(**self.CLEAN, warning_gates=[_Gate("sensitive exfil risk")])
        assert final.verdict == Decision.NEEDS_REVIEW
        assert final.authority == "score_threshold"

    def test_low_confidence_downgrades_allow(self):
        final = _weighted_decision(**{**self.CLEAN, "overall_confidence": 0.3})
        assert final.verdict == Decision.NEEDS_REVIEW
        assert final.authority == "low_confidence"
        assert final.insufficient_data is True

    def test_insufficient_data_downgrades_allow(self):
        final = _weighted_decision(**self.CLEAN, insufficient_data=True)
        assert final.verdict == Decision.NEEDS_REVIEW
        assert final.authority == "insufficient_data"
        assert final.insufficient_data is True

    def test_clean_high_confidence_allows(self):
        final = _weighted_decision(**self.CLEAN)
        assert final.verdict == Decision.ALLOW
        assert final.authority == "score_pass"

    def test_thresholds_are_unchanged(self):
        assert DecisionPolicy.BLOCK_SCORE == 30
        assert DecisionPolicy.REVIEW_SCORE == 75
        assert DecisionPolicy.LOW_CONFIDENCE == 0.5


# =============================================================================
# Engine integration - P1.2 / P1.3
# =============================================================================

class TestEngineInsufficientData:
    def test_zero_data_extension_not_confident_safe(self):
        """A zero-data extension must NOT look like a confident 80/100 safe."""
        engine = ScoringEngine()
        pack = SignalPack(scan_id="empty", extension_id="a" * 32)
        result = engine.calculate_scores(pack, manifest={"name": "x", "manifest_version": 3})

        assert result.insufficient_data is True
        assert result.overall_score <= 65  # pushed into the review band
        assert result.decision == Decision.NEEDS_REVIEW
        # P1.2: confidence must be real, never the 1.0 default.
        assert result.overall_confidence < 1.0

    def test_overall_confidence_reflects_coverage(self):
        """With SAST + VT coverage, confidence should be clearly higher than empty."""
        engine = ScoringEngine()

        empty = SignalPack(scan_id="empty", extension_id="a" * 32)
        empty_result = engine.calculate_scores(empty, manifest={"name": "x", "manifest_version": 3})

        covered = SignalPack(scan_id="covered", extension_id="b" * 32)
        covered.sast = SastSignalPack(deduped_findings=[], files_scanned=20, confidence=0.9)
        covered.network = NetworkSignalPack(enabled=True, confidence=0.7)
        covered_result = engine.calculate_scores(
            covered, manifest={"name": "x", "manifest_version": 3}
        )

        assert covered_result.overall_confidence > empty_result.overall_confidence
        assert covered_result.insufficient_data is False
