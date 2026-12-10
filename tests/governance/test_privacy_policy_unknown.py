"""A privacy policy that is not known is not treated as one that is missing."""

import pytest
from bs4 import BeautifulSoup

from extension_shield.core.extension_metadata import ExtensionMetadata
from extension_shield.governance.signal_pack import (
    PermissionsSignalPack,
    SastSignalPack,
    WebstoreStatsSignalPack,
)
from extension_shield.governance.store_listing_extractor import StoreListingExtractor
from extension_shield.scoring.engine import ScoringEngine
from extension_shield.scoring.gates import HardGates
from tests.scoring.utils import add_permissions, make_min_signal_pack, make_test_manifest

SECTION = """
<section><div><h2>Privacy</h2></div><div>
  <p>The developer has disclosed that it will not collect or use your data.
     To learn more, see the developer's {link}.</p>
  <a href="./detail/abc/privacy"></a>
  <a href="https://developer.chrome.com/docs/webstore/program-policies/limited-use/">approved use cases</a>
</div></section>
"""


def _soup(link):
    return BeautifulSoup(SECTION.format(link=link), "html.parser")


def test_scraper_keeps_the_policy_link():
    soup = _soup('<a href="https://example.com/privacy">privacy policy</a>')
    assert ExtensionMetadata._extract_privacy_policy_url(soup) == "https://example.com/privacy"


@pytest.mark.parametrize(
    "link",
    ["privacy policy", '<a href="javascript:void(0)">privacy policy</a>', '<a href="/p">privacy policy</a>'],
)
def test_scraper_returns_nothing_without_a_web_link(link):
    assert ExtensionMetadata._extract_privacy_policy_url(_soup(link)) is None


def test_scraper_handles_a_page_without_the_section():
    soup = BeautifulSoup("<html><body><h1>Title</h1></body></html>", "html.parser")
    assert ExtensionMetadata._extract_privacy_policy_url(soup) is None


def test_store_listing_uses_the_captured_link():
    listing = StoreListingExtractor().extract_from_metadata(
        {
            "privacy_policy": "To learn more, see the developer's privacy policy.",
            "privacy_policy_url": "https://example.com/privacy",
        }
    )
    assert listing.privacy_policy_url == "https://example.com/privacy"


def _disclosure(has_privacy_policy):
    pack = make_min_signal_pack(scan_id="policy")
    add_permissions(pack, api_permissions=["cookies", "history"], has_broad_host_access=True)
    pack.webstore_stats = WebstoreStatsSignalPack(has_privacy_policy=has_privacy_policy)
    result = ScoringEngine().calculate_scores(pack, make_test_manifest())
    return next(f for f in result.governance_layer.factors if f.name == "DisclosureAlignment")


def test_disclosure_penalises_a_missing_policy_but_not_an_unknown_one():
    assert _disclosure(False).severity > 0
    assert _disclosure(True).severity == 0
    unknown = _disclosure(None)
    assert unknown.severity == 0
    assert unknown.flags == ["signal_unavailable"]
    assert unknown.details["has_privacy_policy"] is None
    assert unknown.confidence < _disclosure(True).confidence


def _exfil_gate(has_privacy_policy, *, broad):
    perms = PermissionsSignalPack(api_permissions=["cookies"], has_broad_host_access=broad)
    stats = WebstoreStatsSignalPack(has_privacy_policy=has_privacy_policy)
    return HardGates().evaluate_sensitive_exfil(perms, SastSignalPack(), stats)


def test_exfil_warning_needs_a_second_reason_that_is_known():
    assert _exfil_gate(False, broad=False).triggered is True
    assert _exfil_gate(None, broad=False).triggered is False
    assert _exfil_gate(True, broad=False).triggered is False


def test_exfil_warning_still_fires_on_permissions_plus_network_when_unknown():
    gate = _exfil_gate(None, broad=True)
    assert gate.triggered is True
    assert "No privacy policy provided" not in gate.reasons
