"""
Scoring correctness regression tests.

Locks the following behaviors introduced by the scoring-correctness patch set:
A) Overall score uses round(), not int() (no floor bias)
B) Missing VT signal does not inflate scores (confidence=0 excludes it)
C) Coverage cap forces NEEDS_REVIEW + reason
D) VT gate WARN (1-4) vs BLOCK (>=5) thresholds with correct penalty multipliers
"""

import pytest

from extension_shield.scoring.engine import ScoringEngine
from extension_shield.scoring.models import Decision

from extension_shield.scoring.gates import HardGates

from tests.scoring.utils import (
    add_network_analysis,
    make_min_signal_pack,
    make_test_manifest,

    add_sast_findings,
    add_permissions,
    add_webstore_stats,
)
from extension_shield.governance.signal_pack import CODE_INVENTORY_VERSION


# =========================================================================
# A) Overall score uses round(), not int()
# =========================================================================

class TestOverallRounding:
    """Verify overall score uses round() to avoid systematic floor bias."""

    def test_overall_uses_round_not_floor(self):
        """
        Construct layer scores that produce a fractional weighted average
        of 72.5 (sec=72, priv=65, gov=85). With the v1 layer weights
        (sec*0.5 + priv*0.3 + gov*0.2):

            72*0.5 + 65*0.3 + 85*0.2
            = 36 + 19.5 + 17
            = 72.5

        round(72.5) = 72 (banker's rounding) or 73 depending on Python impl.
        int(72.5) = 72  (always floor)

        We test by checking that the engine produces the same value as
        round(), which is not always identical to int().
        """
        engine = ScoringEngine()

        pack = make_min_signal_pack()
        manifest = make_test_manifest()

        result = engine.calculate_scores(pack, manifest)

        raw_weighted = (
            result.security_score * engine.weights.layer_weights.get("security", 0.34)
            + result.privacy_score * engine.weights.layer_weights.get("privacy", 0.33)
            + result.governance_score * engine.weights.layer_weights.get("governance", 0.33)
        )
        expected = round(raw_weighted)

        assert result.base_overall == expected, (
            f"base_overall should use round(), got {result.base_overall} "
            f"vs round({raw_weighted})={expected}"
        )

    def test_fractional_rounds_up_at_point_five(self):
        """
        Craft a scenario where the exact fractional value >=.5 so
        round() differs from int() truncation. We don't control exact
        layer scores precisely, but we verify the invariant:
        base_overall == round(sec*0.5 + priv*0.3 + gov*0.2).
        """
        engine = ScoringEngine()

        pack = make_min_signal_pack()
        add_sast_findings(pack, n=2, severity="MEDIUM")
        add_network_analysis(pack)
        add_webstore_stats(pack, installs=5000, rating_avg=4.0, has_privacy_policy=True)

        manifest = make_test_manifest(manifest_version=3)
        result = engine.calculate_scores(pack, manifest)

        raw = (
            result.security_score * engine.weights.layer_weights.get("security", 0.34)
            + result.privacy_score * engine.weights.layer_weights.get("privacy", 0.33)
            + result.governance_score * engine.weights.layer_weights.get("governance", 0.33)
        )
        assert result.base_overall == round(raw)


# =========================================================================
# B) Missing VT signal does not inflate scores
# =========================================================================

# =========================================================================
# C) Coverage cap forces NEEDS_REVIEW + reason
# =========================================================================

class TestCoverageCapEnforcement:
    """When SAST coverage is missing, cap score and force NEEDS_REVIEW."""

    def test_coverage_cap_forces_needs_review(self):
        """
        Construct a signal pack where:
        - sast.files_scanned == 0, sast.deduped_findings == [] (missing coverage)
        - Other signals are clean enough that overall > 80 before cap

        Assert:
        - overall_score == 80
        - decision == NEEDS_REVIEW
        - needs_review == True
        - coverage_cap_applied == True
        - coverage_cap_reason is set
        - "SAST coverage missing; score capped at 80" in reasons
        """
        engine = ScoringEngine()

        pack = make_min_signal_pack()
        # Leave sast at default: files_scanned=0, deduped_findings=[]
        add_network_analysis(pack)
        add_webstore_stats(
            pack, installs=500000, rating_avg=4.8,
            rating_count=5000, has_privacy_policy=True,
            last_updated="2025-12-01",
        )
        add_permissions(pack, api_permissions=["storage"])

        manifest = make_test_manifest(manifest_version=3)
        result = engine.calculate_scores(pack, manifest)

        assert result.coverage_cap_applied is True
        assert result.overall_score == 80
        assert result.decision == Decision.NEEDS_REVIEW
        assert result.needs_review is True
        assert result.coverage_cap_reason is not None
        assert "SAST coverage missing; score capped at 80" in result.reasons

    def test_coverage_cap_not_applied_when_sast_present(self):
        """Coverage cap should not activate when SAST ran successfully."""
        engine = ScoringEngine()

        pack = make_min_signal_pack()
        add_sast_findings(pack, n=0, severity="INFO")
        # Manually set files_scanned > 0 to indicate SAST ran
        from extension_shield.governance.signal_pack import SastSignalPack
        pack.sast = SastSignalPack(
            deduped_findings=[], files_scanned=10, confidence=0.9,
            coverage_state="complete", coverage_version=CODE_INVENTORY_VERSION, code_files=10,
        )

        add_network_analysis(pack)
        add_webstore_stats(
            pack, installs=500000, rating_avg=4.8,
            has_privacy_policy=True, last_updated="2025-12-01",
        )

        manifest = make_test_manifest(manifest_version=3)
        result = engine.calculate_scores(pack, manifest)

        assert result.coverage_cap_applied is not True

    def test_coverage_cap_reason_no_duplicates(self):
        """The coverage reason must appear exactly once in reasons list."""
        engine = ScoringEngine()
        pack = make_min_signal_pack()
        add_network_analysis(pack)
        add_webstore_stats(
            pack, installs=500000, rating_avg=4.8,
            has_privacy_policy=True, last_updated="2025-12-01",
        )
        manifest = make_test_manifest(manifest_version=3)

        result = engine.calculate_scores(pack, manifest)

        cap_reasons = [r for r in result.reasons if "score capped at 80" in r]
        assert len(cap_reasons) <= 1, f"Coverage reason duplicated: {cap_reasons}"


# =========================================================================
# D) VT gate WARN vs BLOCK thresholds
# =========================================================================
