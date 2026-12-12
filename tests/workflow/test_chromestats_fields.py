"""ChromeStats: only the provider's risk assessment is kept, tied to a version."""

import pytest

from extension_shield.core.analyzers.chromestats import ChromeStatsAnalyzer
from extension_shield.governance.tool_adapters import ChromeStatsAdapter
from tests.scoring.utils import make_min_signal_pack

RISK = {
    "riskImpact": 2,
    "riskLikelihood": 1,
    "riskImpactReasons": [
        {"reason": "Broad host access", "severity": "High", "description": "all sites", "risk": 8}
    ],
    "riskLikelihoodReasons": [],
}

# Fields earlier versions scored although the detail response does not carry them.
UNSUPPORTED = {
    "install_trends": {"daily_installs": 90000, "previous_daily_installs": 10, "uninstall_rate": 0.9},
    "current_rating": 1.0,
    "rating_30_days_ago": 5.0,
    "fake_review_probability": 0.99,
    "recent_reviews": [{"rating": 1}] * 20,
    "account_age_days": 1,
    "removed_extensions": 9,
    "policy_violations": [{"type": "malware"}] * 5,
    "country_distribution": {"RU": 900, "CN": 90, "US": 10},
    "similar_extensions": [{"removed": True}] * 5,
}


def _analyze(monkeypatch, response, manifest=None):
    monkeypatch.setenv("CHROMESTATS_API_KEY", "synthetic")
    analyzer = ChromeStatsAnalyzer()
    monkeypatch.setattr(analyzer, "_make_api_request", lambda *_, **__: response)
    return analyzer.analyze("unused", manifest=manifest, metadata={"extension_id": "synthetic"})


def _adapted(raw):
    pack = make_min_signal_pack()
    ChromeStatsAdapter().adapt({"chromestats_analysis": raw}, pack)
    return pack.chromestats


def test_unsupported_fields_do_not_change_the_result(monkeypatch):
    plain = _analyze(monkeypatch, {"risk": RISK, "version": "1.0"})
    noisy = _analyze(monkeypatch, {"risk": RISK, "version": "1.0", **UNSUPPORTED})
    for key in ("total_risk_score", "overall_risk_level", "risk_indicators"):
        assert noisy[key] == plain[key]


def test_unsupported_fields_alone_are_not_evidence(monkeypatch):
    raw = _analyze(monkeypatch, {"version": "1.0", **UNSUPPORTED})
    assert raw["enabled"] is False
    assert _adapted(raw).enabled is False


def test_install_region_is_never_a_risk_indicator(monkeypatch):
    raw = _analyze(monkeypatch, {"risk": RISK, "country_distribution": {"RU": 1000}})
    assert not any("region" in item.lower() for item in raw["risk_indicators"])
    assert "geographic_distribution" not in raw


def test_removed_sections_are_not_reported(monkeypatch):
    raw = _analyze(monkeypatch, {"risk": RISK, **UNSUPPORTED})
    for key in ("install_trends", "rating_patterns", "developer_reputation", "similar_extensions"):
        assert key not in raw


@pytest.mark.parametrize(
    "provider, scanned, match",
    [
        ("2.1.0", "2.1.0", True),
        (" 2.1.0 ", "2.1.0", True),
        ("2.2.0", "2.1.0", False),
        (None, "2.1.0", None),
        ("2.1.0", None, None),
    ],
)
def test_assessment_is_tied_to_the_scanned_version(monkeypatch, provider, scanned, match):
    response = {"risk": RISK}
    if provider is not None:
        response["version"] = provider
    manifest = {"version": scanned} if scanned is not None else None
    raw = _analyze(monkeypatch, response, manifest)
    assert raw["version_match"] is match
    assert _adapted(raw).version_match is match


def test_packs_saved_before_this_change_still_load():
    from extension_shield.governance.signal_pack import ChromeStatsSignalPack

    pack = ChromeStatsSignalPack.model_validate(
        {"enabled": True, "total_risk_score": 4, "install_trends": {"risk_score": 2}}
    )
    assert pack.version_match is None
