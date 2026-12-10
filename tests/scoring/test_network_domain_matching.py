"""NetworkExfil: a known domain is the host or a subdomain of it, never a substring."""

import pytest

from extension_shield.governance.signal_pack import NetworkSignalPack, PermissionsSignalPack
from extension_shield.scoring.normalizers import _host_of, normalize_network_exfil


def _labels(*domains):
    network = NetworkSignalPack(enabled=True, domains=list(domains), confidence=0.7)
    factor = normalize_network_exfil(network, PermissionsSignalPack())
    return factor, [p.split(":")[1] for p in factor.details["patterns_found"]]


@pytest.mark.parametrize(
    "domain",
    ["cdn.jsdelivr.net", "CDN.jsdelivr.net.", "https://unpkg.com/pkg@1/x.js", "code.jquery.com:443"],
)
def test_known_cdn_is_recognised(domain):
    assert _labels(domain)[1] == ["known_cdn"]


@pytest.mark.parametrize(
    "domain", ["mixpanel.com", "api.mixpanel.com", "https://www.google-analytics.com/collect?v=1"]
)
def test_analytics_host_and_subdomains_are_recognised(domain):
    assert _labels(domain)[1] == ["analytics"]


@pytest.mark.parametrize(
    "domain",
    [
        "cdn.jsdelivr.net.example.org",
        "notunpkg.com",
        "unpkg.com.example.org",
        "https://example.org/cdn.jsdelivr.net/x.js",
        "https://unpkg.com@example.org/x.js",
        "notmixpanel.com",
        "mixpanel.com.example.org",
    ],
)
def test_lookalikes_are_unknown(domain):
    assert _labels(domain)[1] == ["unknown"]


def test_lookalike_of_a_cdn_scores_as_an_unknown_domain():
    real, _ = _labels("cdn.jsdelivr.net")
    fake, _ = _labels("cdn.jsdelivr.net.example.org")
    unknown, _ = _labels("example.org")
    assert fake.severity == unknown.severity > real.severity


def test_pattern_order_is_stable():
    domains = [f"host{i}.example.org" for i in range(8)]
    first, _ = _labels(*domains)
    assert first.details["patterns_found"] == [f"domain:unknown:{d}" for d in domains]


@pytest.mark.parametrize("value", [None, 5, "", "   ", "https://"])
def test_host_of_tolerates_bad_values(value):
    assert _host_of(value) == ""
