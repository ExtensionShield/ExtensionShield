"""Regression tests for WebstoreStatsAdapter reputation-signal capture.

Guards the `installs` mapping fix: the webstore metadata key is `user_count`,
not `users`. Reading the wrong key made `installs` default to 0 for every
extension, so popular extensions were falsely treated as "very few users".
"""

from extension_shield.governance.signal_pack import SignalPack
from extension_shield.governance.tool_adapters import WebstoreStatsAdapter


def _adapt(metadata):
    pack = SignalPack(scan_id="webstore-test")
    WebstoreStatsAdapter().adapt(metadata, pack)
    return pack.webstore_stats


def test_installs_read_from_user_count_key():
    """A 300k-user extension must record installs=300000, not 0."""
    stats = _adapt(
        {
            "user_count": 300000,
            "rating": 4.9,
            "ratings_count": 1600,
            "privacy_policy": "This developer discloses ...",
            "last_updated": "June 29, 2026",
        }
    )
    assert stats.installs == 300000
    # And the reputation signal is not falsely tripping the low-user penalty.
    assert stats.installs is not None and stats.installs >= 1000


def test_installs_parses_formatted_counts_and_legacy_key():
    assert _adapt({"user_count": "1,000,000+"}).installs == 1_000_000
    # Legacy `users` key still works as a fallback.
    assert _adapt({"users": "40000"}).installs == 40000


def test_privacy_policy_is_present_when_the_listing_links_one():
    linked = {"user_count": 100, "privacy_policy": "See the developer's privacy policy.",
              "privacy_policy_url": "https://example.com/privacy"}
    assert _adapt(linked).has_privacy_policy is True
    # Older saved listings kept the address only when it was written out in the text.
    in_text = {"user_count": 100, "privacy_policy": "Policy: https://example.com/privacy"}
    assert _adapt(in_text).has_privacy_policy is True
    assert _adapt({"user_count": 100, "privacyPolicyUrl": "https://example.com/p"}).has_privacy_policy is True


def test_privacy_policy_is_missing_only_when_the_section_was_read_and_names_none():
    read = {"user_count": 100, "privacy_policy": "The developer has not disclosed any data use.",
            "privacy_policy_url": None}
    assert _adapt(read).has_privacy_policy is False


def test_privacy_policy_is_unknown_without_a_readable_listing():
    assert _adapt({"user_count": 100}).has_privacy_policy is None
    assert _adapt({"user_count": 100, "privacy_policy": None}).has_privacy_policy is None
    # The text points at a policy but the link was lost: not a "no".
    lost = {"user_count": 100, "privacy_policy": "More detail in the developer's privacy policy."}
    assert _adapt(lost).has_privacy_policy is None
    assert _adapt({"user_count": 100, "privacy_policy_url": "javascript:alert(1)"}).has_privacy_policy is None


def test_installs_none_when_no_user_count():
    """No user data at all -> installs is None (unknown), not a misleading 0."""
    assert _adapt({"rating": 4.0}).installs is None
