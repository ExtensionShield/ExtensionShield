"""Gates and coverage computed outside the scoring engine (migration plan §4.8 rows 1 and 2).

The decision table reads the hard gates and the coverage gaps. Both are facts of
the signal pack and the manifest, so they are evaluated without the engine. These
tests pin that the extraction changes nothing: the same gaps, in the same order
and wording, and the same engine result whether the gates are passed in or not.
"""

import pytest

from extension_shield.scoring.coverage import (
    INSUFFICIENT_DATA_REASON,
    SAST_FAILED_REASON,
    SAST_MISSING_CAPPED_REASON,
    SAST_MISSING_REASON,
    evaluate_coverage,
    worded_gaps,
)
from extension_shield.scoring.engine import ScoringEngine
from extension_shield.scoring.gates import HardGates
from tests.scoring.utils import (
    add_network_analysis,
    add_permissions,
    add_sast_findings,
    add_webstore_stats,
    make_critical_sast_signal_pack,
    make_min_signal_pack,
    make_risky_signal_pack,
    make_test_manifest,
    set_code_coverage,
)


def _sast_missing(score_above_80: bool):
    """No file scanned, network analysis ran; the score lands above or below 80."""
    pack = make_min_signal_pack()
    add_network_analysis(pack)
    if score_above_80:
        add_webstore_stats(
            pack, installs=500_000, rating_avg=4.8, rating_count=5000, has_privacy_policy=True
        )
    else:
        add_permissions(
            pack,
            api_permissions=["tabs", "cookies", "webRequest", "history", "debugger",
                             "nativeMessaging", "clipboardRead", "management", "proxy"],
            host_permissions=["<all_urls>"],
            has_broad_host_access=True,
        )
    return pack


def _failed(files_scanned: int, network: bool = False):
    pack = make_min_signal_pack()
    if network:
        add_network_analysis(pack)
    pack.sast.files_scanned = files_scanned
    pack.sast.scan_error = True
    return pack


def _partial(state, unanalyzed=0, outdated=False, recorded=True, code_files=None):
    pack = set_code_coverage(make_min_signal_pack(), state=state, unanalyzed=unanalyzed)
    if outdated:
        pack.sast.coverage_version = 1
    if not recorded:
        pack.sast.coverage_state = None
    if code_files is not None:
        pack.sast.code_files = code_files
    return pack


def _negative_count(network: bool, failed: bool = False, recorded: bool = False):
    """A saved report with files_scanned = -1 and no SAST findings."""
    pack = set_code_coverage(make_min_signal_pack()) if recorded else make_min_signal_pack()
    if network:
        add_network_analysis(pack)
    pack.sast.files_scanned = -1
    if failed:
        pack.sast.scan_error = True
    return pack


CASES = {
    "negative_count_network": lambda: _negative_count(True),
    "negative_count_no_network": lambda: _negative_count(False),
    "negative_count_network_failed": lambda: _negative_count(True, failed=True),
    "negative_count_network_recorded": lambda: _negative_count(True, recorded=True),
    "nothing_ran": lambda: make_min_signal_pack(),
    "sast_missing_score_capped": lambda: _sast_missing(True),
    "sast_missing_below_80": lambda: _sast_missing(False),
    "complete": lambda: set_code_coverage(make_min_signal_pack()),
    "partial": lambda: _partial("partial", unanalyzed=3),
    "partial_no_counts": lambda: _partial("partial", code_files=0),
    "no_code": lambda: _partial("no_code"),
    "not_recorded": lambda: _partial("complete", recorded=False),
    "older_inventory": lambda: _partial("complete", outdated=True),
    "failed_after_files": lambda: _failed(4),
    "failed_nothing_scanned": lambda: _failed(0),
    "failed_nothing_scanned_network": lambda: _failed(0, network=True),
    "findings_without_files": lambda: add_sast_findings(make_min_signal_pack(), n=2),
    "risky": make_risky_signal_pack,
    "critical": make_critical_sast_signal_pack,
}


NOT_RECORDED = (
    "SAST coverage was not recorded for this scan; a rescan is needed to confirm "
    "every code unit was analyzed"
)

# What the engine gave on production master 6f67f38, before the extraction:
# (coverage reasons, insufficient_data, overall score, decision). Pinned here so a
# change to the shared coverage module cannot move the engine and the table
# together unnoticed.
BEFORE = {
    # files_scanned = -1 is not "zero files scanned": with network analysis it
    # falls through to the partial-coverage gap, not the missing-analysis one.
    "negative_count_network": ([NOT_RECORDED], False, 65, "NEEDS_REVIEW"),
    "negative_count_no_network": ([INSUFFICIENT_DATA_REASON], True, 65, "NEEDS_REVIEW"),
    "negative_count_network_failed": ([SAST_FAILED_REASON], False, 65, "NEEDS_REVIEW"),
    "negative_count_network_recorded": (
        ["SAST coverage was partial: 0 of 1 code units were not analyzed"],
        False,
        65,
        "NEEDS_REVIEW",
    ),
    "complete": ([], False, 100, "ALLOW"),
    "critical": ([NOT_RECORDED], False, 65, "BLOCK"),
    "failed_after_files": ([SAST_FAILED_REASON], False, 65, "NEEDS_REVIEW"),
    "failed_nothing_scanned": (
        [INSUFFICIENT_DATA_REASON, SAST_FAILED_REASON], True, 65, "NEEDS_REVIEW"
    ),
    "failed_nothing_scanned_network": (
        [SAST_MISSING_CAPPED_REASON, SAST_FAILED_REASON], False, 65, "NEEDS_REVIEW"
    ),
    "findings_without_files": ([NOT_RECORDED], False, 65, "NEEDS_REVIEW"),
    "no_code": (
        [
            "SAST found no code the package names; only text files that could run "
            "as scripts were scanned"
        ],
        False,
        65,
        "NEEDS_REVIEW",
    ),
    "not_recorded": ([NOT_RECORDED], False, 65, "NEEDS_REVIEW"),
    "nothing_ran": ([INSUFFICIENT_DATA_REASON], True, 65, "NEEDS_REVIEW"),
    "older_inventory": (
        [
            "SAST coverage was recorded by an older code inventory; a rescan is needed "
            "to confirm every code unit was analyzed"
        ],
        False,
        65,
        "NEEDS_REVIEW",
    ),
    "partial": (
        ["SAST coverage was partial: 3 of 4 code units were not analyzed"],
        False,
        65,
        "NEEDS_REVIEW",
    ),
    "partial_no_counts": (
        ["SAST coverage was partial: not every code unit was analyzed"],
        False,
        65,
        "NEEDS_REVIEW",
    ),
    "risky": ([NOT_RECORDED], False, 61, "NEEDS_REVIEW"),
    "sast_missing_below_80": ([SAST_MISSING_REASON], False, 76, "NEEDS_REVIEW"),
    "sast_missing_score_capped": ([SAST_MISSING_CAPPED_REASON], False, 80, "NEEDS_REVIEW"),
}


def test_every_case_is_pinned():
    assert sorted(BEFORE) == sorted(CASES)


@pytest.mark.parametrize("name", sorted(CASES))
def test_engine_is_unchanged(name):
    reasons, insufficient, score, decision = BEFORE[name]
    result = ScoringEngine().calculate_scores(CASES[name](), make_test_manifest())
    assert result.coverage_review_reasons == reasons
    assert result.insufficient_data is insufficient
    assert result.overall_score == score
    assert result.decision.value == decision


@pytest.mark.parametrize("name", sorted(CASES))
def test_table_receives_what_it_received_from_the_engine(name):
    """The table's coverage inputs, computed without the engine, equal the old ones."""
    reasons, insufficient, _, _ = BEFORE[name]
    coverage = evaluate_coverage(CASES[name]())
    assert list(worded_gaps(coverage, reasons)) == reasons
    assert coverage.analyzed is (not insufficient)
    # Without the engine's wording, only the capped sentence differs.
    plain = [SAST_MISSING_REASON if r == SAST_MISSING_CAPPED_REASON else r for r in reasons]
    assert list(coverage.gaps) == plain


def test_negative_file_count_with_network_keeps_master_behavior():
    """Regression: -1 files, no findings, network analysis ran (master 6f67f38).

    Treating -1 as "no file scanned" would cap at 80 with the missing-analysis
    reason; master scores 65 with the not-recorded reason.
    """
    pack = _negative_count(True)
    result = ScoringEngine().calculate_scores(pack, make_test_manifest())
    assert result.overall_score == 65
    assert result.coverage_review_reasons == [NOT_RECORDED]
    assert result.coverage_cap_reason == NOT_RECORDED
    assert result.decision.value == "NEEDS_REVIEW"
    coverage = evaluate_coverage(pack)
    assert not coverage.sast_missing and not coverage.insufficient_data
    assert coverage.gaps == (NOT_RECORDED,)


def test_only_the_capped_wording_comes_from_the_engine():
    """Without the engine, the capped scan's gap still exists, worded as not analyzed."""
    pack = _sast_missing(True)
    result = ScoringEngine().calculate_scores(pack, make_test_manifest())
    assert result.coverage_review_reasons == [SAST_MISSING_CAPPED_REASON]
    assert evaluate_coverage(pack).gaps == (SAST_MISSING_REASON,)
    assert worded_gaps(evaluate_coverage(pack), None) == (SAST_MISSING_REASON,)


@pytest.mark.parametrize("name", sorted(CASES))
def test_engine_result_is_the_same_with_gates_passed_in(name):
    manifest = make_test_manifest()
    alone = ScoringEngine()
    expected = alone.calculate_scores(CASES[name](), manifest)

    pack = CASES[name]()
    gates = HardGates().evaluate_all(pack, manifest)
    given = ScoringEngine()
    actual = given.calculate_scores(pack, manifest, gate_results=gates)

    assert actual.model_dump(exclude={"created_at"}) == expected.model_dump(
        exclude={"created_at"}
    )
    assert given.get_gate_results() == gates
    assert [g.__dict__ for g in alone.get_gate_results()] == [g.__dict__ for g in gates]
