"""
Tests for the single Decision Authority (scoring.decision.resolve).

resolve() has two modes: table mode (tests/scoring/test_decision_table.py) and
baseline mode, below and in tests/scoring/test_resolve_baseline_mode.py. Neither
reads a score. The weighted-score chain that decided before the table was
removed in phase 7.6.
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
from extension_shield.scoring.models import Decision
from tests.scoring.decide_pack import decide_pack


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
# A scan with no evidence (the table)
# =============================================================================

class TestInsufficientData:
    def test_zero_data_extension_is_not_allowed(self):
        """A zero-data extension is reviewed for its coverage gap, never allowed."""
        pack = SignalPack(scan_id="empty", extension_id="a" * 32)
        result = decide_pack(pack, manifest={"name": "x", "manifest_version": 3})

        assert result.insufficient_data is True
        assert result.decision == Decision.NEEDS_REVIEW
        assert result.authority == "table_coverage"

    def test_coverage_clears_insufficient_data(self):
        covered = SignalPack(scan_id="covered", extension_id="b" * 32)
        covered.sast = SastSignalPack(deduped_findings=[], files_scanned=20, confidence=0.9)
        covered.network = NetworkSignalPack(enabled=True, confidence=0.7)
        result = decide_pack(covered, manifest={"name": "x", "manifest_version": 3})
        assert result.coverage.insufficient_data is False
