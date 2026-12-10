"""Governance/Consistency: only package behavior can contradict a benign claim."""

from extension_shield.scoring.engine import ScoringEngine
from tests.scoring.utils import (
    add_permissions,
    add_sast_findings,
    add_webstore_stats,
    make_min_signal_pack,
)

THEME = {"manifest_version": 3, "name": "Calm theme", "description": "A quiet color theme"}
TOOL = {"manifest_version": 3, "name": "Tab notes", "description": "Notes for the current page"}


def _consistency(manifest, *, last_updated="2026-11-01", rating_avg=4.6, sast=0, permissions=()):
    pack = make_min_signal_pack(scan_id="consistency")
    add_permissions(pack, api_permissions=list(permissions))
    add_webstore_stats(pack, installs=50_000, rating_avg=rating_avg, last_updated=last_updated)
    if sast:
        add_sast_findings(pack, n=sast, severity="CRITICAL")
    result = ScoringEngine().calculate_scores(pack, manifest)
    factor = next(f for f in result.governance_layer.factors if f.name == "Consistency")
    maintenance = next(f for f in result.security_layer.factors if f.name == "Maintenance")
    return factor, maintenance, result


def test_stale_theme_is_not_a_purpose_mismatch():
    factor, maintenance, _ = _consistency(THEME, last_updated="2021-01-01")
    assert maintenance.severity > 0.5
    assert factor.severity == 0
    assert factor.flags == []


def test_update_age_is_still_scored_once_in_maintenance():
    _, _, fresh = _consistency(THEME)
    _, _, stale = _consistency(THEME, last_updated="2021-01-01")
    assert stale.security_score < fresh.security_score
    assert stale.governance_score == fresh.governance_score


def test_low_rating_on_a_theme_is_not_a_purpose_mismatch():
    factor, _, _ = _consistency(THEME, rating_avg=1.2)
    assert factor.severity == 0


def test_theme_with_critical_code_findings_is_still_a_mismatch():
    factor, _, _ = _consistency(THEME, sast=6)
    assert factor.severity == 0.6
    assert factor.flags == ["benign_claim_risky_behavior"]


def test_theme_with_high_privacy_risk_is_still_a_mismatch():
    factor, _, _ = _consistency(
        THEME, permissions=("cookies", "history", "webRequest", "tabs", "clipboardRead")
    )
    assert factor.details["has_high_privacy_risk"] is True
    assert factor.severity == 0.6


def test_non_benign_claim_is_unaffected():
    factor, _, _ = _consistency(TOOL, last_updated="2021-01-01", sast=6)
    assert factor.severity == 0
