"""
ALLOW coverage policy (ADR 0002, 2026-12 exception).

No analyzer produces network results and VirusTotal is gone, so ALLOW rests on
static analysis alone. It is reachable only when Semgrep analyzed every code file
in the package without an error. Partial, failed, missing, and unrecorded code
coverage stay in review, and hard blocks are unchanged.
"""

import pytest

from extension_shield.governance.signal_pack import CODE_INVENTORY_VERSION, SastSignalPack
from extension_shield.scoring.decision import ALLOW_SCOPE_NOTE
from extension_shield.scoring.engine import DecisionPolicy
from extension_shield.scoring.engine import INSUFFICIENT_DATA_SCORE_CAP, ScoringEngine
from extension_shield.scoring.models import Decision
from tests.scoring.utils import (
    add_network_analysis,
    add_sast_findings,
    add_webstore_stats,
    make_min_signal_pack,
    make_test_manifest,
)

COVERAGE_CASES = {
    # state: (files_scanned, code_files, unanalyzed_files, scan_error)
    "complete": (12, 12, 0, False),
    "partial": (12, 15, 3, False),
    "not_analyzed": (0, 4, 4, False),
    "failed": (12, 12, 0, True),
    "no_code": (0, 0, 0, False),
    None: (12, None, 0, False),  # scan predates coverage recording
}


def _build(state, network=False):
    files, code_files, unanalyzed, scan_error = COVERAGE_CASES[state]
    pack = make_min_signal_pack(scan_id=f"cov-{state}-{network}")
    pack.sast = SastSignalPack(
        files_scanned=files,
        confidence=0.9,
        scan_error=scan_error,
        coverage_state="failed" if scan_error else state,
        coverage_version=CODE_INVENTORY_VERSION if state else None,
        code_files=code_files,
        unanalyzed_files=unanalyzed,
    )
    if network:
        add_network_analysis(pack, domains=[], confidence=0.7)
    add_webstore_stats(
        pack, installs=500000, rating_avg=4.8, rating_count=5000,
        has_privacy_policy=True, last_updated="2025-12-01",
    )
    return pack


def _score(pack):
    return ScoringEngine().calculate_scores(pack, make_test_manifest())


@pytest.mark.parametrize("network", [False, True])
@pytest.mark.parametrize("state", list(COVERAGE_CASES))
def test_only_complete_code_coverage_can_allow(state, network):
    result = _score(_build(state, network))
    if state == "complete":
        assert result.decision == Decision.ALLOW
        assert result.coverage_cap_applied is not True
        assert result.overall_score > DecisionPolicy.REVIEW_SCORE
    else:
        assert result.decision == Decision.NEEDS_REVIEW
        # Without code files the older SAST-missing branch keeps its 80 cap.
        cap = 80 if network and state in ("not_analyzed", "no_code") else INSUFFICIENT_DATA_SCORE_CAP
        assert result.overall_score <= cap
        assert result.coverage_review_reasons


def test_complete_coverage_allows_without_network():
    result = _score(_build("complete"))
    assert result.decision == Decision.ALLOW
    assert not any("network" in reason.lower() for reason in result.coverage_review_reasons)


def test_allow_is_labeled_as_limited_to_the_checks_performed():
    result = _score(_build("complete"))
    assert result.decision == Decision.ALLOW
    assert ALLOW_SCOPE_NOTE in result.reasons
    assert "Network behavior" in ALLOW_SCOPE_NOTE
    assert "were not assessed" in ALLOW_SCOPE_NOTE


@pytest.mark.parametrize(
    "state, expected",
    [
        ("partial", "SAST coverage was partial: 3 of 15 code units were not analyzed"),
        (None, "SAST coverage was not recorded"),
        ("failed", "SAST scan failed or was incomplete"),
        ("not_analyzed", "Insufficient analysis coverage"),
        ("no_code", "Insufficient analysis coverage"),
    ],
)
def test_review_reason_names_the_coverage_gap(state, expected):
    result = _score(_build(state))
    assert any(reason.startswith(expected) for reason in result.coverage_review_reasons)


@pytest.mark.parametrize("state", list(COVERAGE_CASES))
def test_critical_sast_blocks_regardless_of_coverage(state):
    pack = _build(state)
    add_sast_findings(pack, n=3, severity="CRITICAL")
    result = _score(pack)
    assert result.decision == Decision.BLOCK
    assert "CRITICAL_SAST" in result.hard_gates_triggered


def test_coverage_cap_lowers_a_block_score_but_not_the_verdict():
    pack = _build("partial")
    add_sast_findings(pack, n=3, severity="CRITICAL")
    result = _score(pack)
    assert result.decision == Decision.BLOCK
    assert result.overall_score <= INSUFFICIENT_DATA_SCORE_CAP


def test_sast_missing_with_network_keeps_the_80_cap():
    pack = make_min_signal_pack(scan_id="sast-missing-network")
    add_network_analysis(pack, domains=[], confidence=0.7)
    add_webstore_stats(
        pack, installs=500000, rating_avg=4.8, rating_count=5000,
        has_privacy_policy=True, last_updated="2025-12-01",
    )
    result = _score(pack)
    assert result.decision == Decision.NEEDS_REVIEW
    assert result.coverage_cap_applied is True
    assert result.coverage_cap_reason.startswith("SAST coverage missing")


@pytest.mark.parametrize("version", [None, 1])
def test_complete_coverage_from_an_older_inventory_stays_in_review(version):
    pack = _build("complete")
    pack.sast.coverage_version = version
    result = _score(pack)
    assert result.overall_score == INSUFFICIENT_DATA_SCORE_CAP
    assert result.decision == Decision.NEEDS_REVIEW
    assert any("older code inventory" in reason for reason in result.coverage_review_reasons)


def test_text_scanned_without_named_code_stays_in_review():
    pack = _build("complete")
    pack.sast.coverage_state = "no_code"
    pack.sast.code_files = 1
    pack.sast.unanalyzed_files = 0
    result = _score(pack)
    assert result.decision == Decision.NEEDS_REVIEW
    assert "SAST found no code the package names" in " ".join(result.coverage_review_reasons)
