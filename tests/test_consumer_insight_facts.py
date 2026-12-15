"""Safety labels read obfuscation and update age from the signal pack (phase 7.6)."""

from datetime import datetime, timezone
from types import SimpleNamespace

from extension_shield.core.report_view_model import build_consumer_insights, listing_and_code_facts

AS_OF = datetime(2026, 12, 11, tzinfo=timezone.utc)


def _pack(obfuscated=0, suspicious=0, files=(), last_updated=None, rating=None, installs=None):
    return SimpleNamespace(
        entropy=SimpleNamespace(
            obfuscated_count=obfuscated, suspicious_count=suspicious, suspected_obfuscation_files=list(files)
        ),
        webstore_stats=SimpleNamespace(last_updated=last_updated, rating_avg=rating, installs=installs),
    )


def _labels(facts):
    insights = build_consumer_insights({"decision": "ALLOW"}, {}, {}, {}, {}, [], [], facts=facts)
    return {label["id"]: label for label in insights["safety_label"]}


def test_clean_code_reads_no_obfuscation():
    facts = listing_and_code_facts(_pack(), as_of=AS_OF)
    label = _labels(facts)["obfuscation"]
    assert facts["obfuscation_present"] is False
    assert label["value"] == "NO" and label["evidence_ids"] == []


def test_obfuscated_files_are_the_evidence():
    facts = listing_and_code_facts(_pack(obfuscated=1, files=["a.js", "b.js"]), as_of=AS_OF)
    label = _labels(facts)["obfuscation"]
    assert label["value"] == "YES"
    assert label["evidence_ids"] == ["entropy:file:a.js", "entropy:file:b.js"]


def test_update_age_from_the_listing_date():
    for date in ("2025-03-17", "March 17, 2025", "17 March 2025", "03/17/2025"):
        facts = listing_and_code_facts(_pack(last_updated=date), as_of=AS_OF)
        assert facts["days_since_update"] == 634
        assert facts["update_evidence"] == ["maintenance:days:634"]
    label = _labels(listing_and_code_facts(_pack(last_updated="2025-03-17"), as_of=AS_OF))["recently_updated"]
    assert label["value"] != "UNKNOWN" and "not available" not in label["why"]


def test_no_listing_date_is_unknown():
    facts = listing_and_code_facts(_pack(last_updated="soon"), as_of=AS_OF)
    assert facts["days_since_update"] is None
    assert _labels(facts)["recently_updated"]["value"] == "UNKNOWN"


def test_listing_trust_needs_a_very_low_rating_and_few_installs():
    assert listing_and_code_facts(_pack(rating=1.5, installs=10))["low_trust"] is True
    assert listing_and_code_facts(_pack(rating=1.5, installs=5000))["low_trust"] is False
    assert listing_and_code_facts(_pack(rating=4.5, installs=10))["low_trust"] is False
