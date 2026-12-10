"""A signal that is missing is left out of the score; it is not a clean result."""

import pytest

from extension_shield.governance.signal_pack import (
    EntropySignalPack,
    NetworkSignalPack,
    PermissionsSignalPack,
    WebstoreStatsSignalPack,
)
from extension_shield.scoring.engine import ScoringEngine
from extension_shield.scoring.normalizers import (
    SIGNAL_UNAVAILABLE,
    normalize_entropy,
    normalize_maintenance_health,
    normalize_network_exfil,
    normalize_webstore_trust,
)
from tests.scoring.utils import (
    add_permissions,
    add_sast_findings,
    add_webstore_stats,
    make_min_signal_pack,
    make_test_manifest,
)


def _unavailable(factor):
    return SIGNAL_UNAVAILABLE in factor.flags


def test_missing_signals_are_flagged_and_carry_no_severity():
    for factor in (
        normalize_entropy(EntropySignalPack(files_analyzed=0)),
        normalize_webstore_trust(WebstoreStatsSignalPack()),
        normalize_maintenance_health(WebstoreStatsSignalPack()),
        normalize_network_exfil(NetworkSignalPack(enabled=False), PermissionsSignalPack()),
    ):
        assert _unavailable(factor), factor.name
        assert factor.severity == 0, factor.name


def test_measured_signals_are_not_flagged():
    listing = WebstoreStatsSignalPack(installs=5000, rating_avg=4.6, last_updated="2026-11-20")
    for factor in (
        normalize_entropy(EntropySignalPack(files_analyzed=4)),
        normalize_webstore_trust(listing),
        normalize_maintenance_health(listing),
        normalize_network_exfil(NetworkSignalPack(enabled=True, confidence=0.7), PermissionsSignalPack()),
    ):
        assert not _unavailable(factor), factor.name


def test_a_listing_with_only_a_rating_is_still_measured():
    factor = normalize_webstore_trust(WebstoreStatsSignalPack(rating_avg=2.5))
    assert not _unavailable(factor)
    assert factor.severity > 0


def test_recent_update_is_not_penalised():
    from datetime import datetime, timezone

    stats = WebstoreStatsSignalPack(last_updated="2026-11-20")
    factor = normalize_maintenance_health(stats, as_of=datetime(2026, 12, 6, tzinfo=timezone.utc))
    assert factor.severity == 0
    assert not _unavailable(factor)


def _security(pack):
    return ScoringEngine().calculate_scores(pack, make_test_manifest()).security_score


def _with_findings(**listing):
    pack = make_min_signal_pack(scan_id="missing")
    add_sast_findings(pack, n=4, severity="HIGH")
    pack.entropy = EntropySignalPack(files_analyzed=6)
    if listing:
        add_webstore_stats(pack, **listing)
    return pack


def test_missing_listing_never_scores_better_than_the_best_listing():
    best = _with_findings(installs=500_000, rating_avg=4.9, last_updated="2026-11-20")
    assert _security(_with_findings()) <= _security(best)


def test_missing_entropy_never_scores_better_than_a_clean_analysis():
    clean = _with_findings()
    missing = _with_findings()
    missing.entropy = EntropySignalPack(files_analyzed=0)
    assert _security(missing) <= _security(clean)


def test_missing_network_analysis_never_scores_better_than_a_clean_one():
    def privacy(network):
        pack = make_min_signal_pack(scan_id="net")
        add_permissions(pack, api_permissions=["cookies", "history", "tabs"])
        pack.network = network
        return ScoringEngine().calculate_scores(pack, make_test_manifest()).privacy_score

    clean = NetworkSignalPack(enabled=True, confidence=0.7)
    assert privacy(NetworkSignalPack(enabled=False)) <= privacy(clean)


def test_a_layer_with_nothing_measured_scores_100_and_is_left_to_coverage_rules():
    result = ScoringEngine().calculate_scores(make_min_signal_pack(), make_test_manifest())
    assert result.decision.value == "NEEDS_REVIEW"
