"""A scan records what the privacy section of the store page says.

Only the store's fixed sentences are read. The record is kept with the scan, no page shows
it, and nothing that decides reads it.
"""

import json
import re

import pytest

from extension_shield.api.retired_score_fields import strip_batch, strip_enforcement, strip_report, strip_rows
from extension_shield.governance import decision_refresh, privacy_section, store_listing_extractor
from extension_shield.governance.schemas import StoreListing
from extension_shield.governance.store_listing_extractor import StoreListingExtractor
from tests.core.test_file_names import CODE_RULE, FLOW_RULE
from tests.rules import code_map, crafted_scan

TOP = """Manage extensions and learn how they're being used in your organization
Try Chrome Enterprise Core
"""
BOTTOM = """This developer declares that your data is
Not being sold to third parties, outside of the
approved use cases
Not being used or transferred for purposes that are unrelated to the item's core functionality
Not being used or transferred to determine creditworthiness or for lending purposes"""
NO_COLLECTION = "The developer has disclosed that it will not collect or use your data."


def declares(*labels, name="Tab Tidy", end="See details\n"):
    """The section of an item that lists these types of data."""
    told = (
        f"{name} has disclosed the following information regarding the collection and usage of your data. "
        "More detailed information can be found in the developer's\nprivacy policy\n.\n"
    )
    return TOP + told + f"{name} handles the following:\n" + "".join(f"{label}\n" for label in labels) + end + BOTTOM


def collects_nothing(sentence=NO_COLLECTION + " To learn more, see the developer\u2019s\nprivacy policy\n.\n"):
    """The section of an item that states that it collects no data."""
    return TOP + sentence + BOTTOM


def _read(text):
    found = privacy_section.read(text)
    return found["state"], found["data_types"]


@pytest.mark.parametrize(
    "labels, types",
    [
        (["Location"], ["location"]),
        (["Web history", "Location"], ["location", "web_history"]),
        (list(privacy_section.DATA_TYPES), list(privacy_section.DATA_TYPES.values())),
    ],
    ids=["one", "two", "all"],
)
def test_the_types_that_a_page_lists(labels, types):
    assert _read(declares(*labels)) == ("types_declared", types)
    # The older reader keeps the heading as the first line.
    assert _read("Privacy\n" + declares(*labels)) == ("types_declared", types)


@pytest.mark.parametrize(
    "text",
    [collects_nothing(), collects_nothing(NO_COLLECTION + "\n")],
    ids=["with a policy link", "without one"],
)
def test_a_page_that_states_no_collection(text):
    assert _read(text) == ("no_collection_stated", [])


@pytest.mark.parametrize("text", [None, ""])
def test_a_page_without_a_privacy_section(text):
    assert _read(text) == ("empty", [])


NOT_UNDERSTOOD = {
    "only the lines that every page has": TOP + BOTTOM,
    "another wording of no collection": collects_nothing("The developer says that it collects no data.\n"),
    "no collection inside a longer line": collects_nothing(NO_COLLECTION + " Usage counts are kept.\n"),
    "another language": "Der Entwickler hat angegeben, dass keine Daten erhoben oder verwendet werden.",
    "a type that is not known": declares("Location", "Shoe size"),
    "a type named twice": declares("Location", "Location"),
    "a list without types": declares(),
    "a list without its end": declares("Location", end=""),
    "two lists": declares("Location") + "\n" + declares("Web history"),
    "types and no collection": declares("Location") + "\n" + NO_COLLECTION,
    "not a text": ["Location"],
}


@pytest.mark.parametrize("text", NOT_UNDERSTOOD.values(), ids=NOT_UNDERSTOOD)
def test_other_text_is_not_understood(text):
    assert _read(text) == ("not_understood", [])


@pytest.mark.parametrize("name", ["Location", NO_COLLECTION, "What handles the following:"])
def test_the_name_of_the_item_is_not_read_as_a_statement(name):
    assert _read(declares("Web history", name=name)) == ("types_declared", ["web_history"])
    assert _read(declares("Shoe size", name=name)) == ("not_understood", [])


def _dump(listing: StoreListing) -> dict:
    return {key: value for key, value in listing.model_dump(mode="json").items() if key != "extraction"}


def test_the_listing_of_a_page_that_was_read_holds_the_record():
    listing = StoreListingExtractor().extract_from_metadata({"privacy_policy": declares("Location")})
    assert _dump(listing)["privacy_section"] == {"state": "types_declared", "data_types": ["location"]}
    assert listing.extraction.status == "ok"


@pytest.mark.parametrize(
    "listing",
    [
        StoreListingExtractor().create_local_upload_listing(),
        StoreListingExtractor().create_unread_listing(),
        StoreListingExtractor().extract_from_url("https://tool.example/"),
    ],
    ids=["upload", "page not read", "no store address"],
)
def test_a_scan_without_a_page_that_was_read(listing):
    assert _dump(listing)["privacy_section"] == {"state": "not_read", "data_types": []}


TEXTS = [
    None, "", declares("Location", "Web history"), collects_nothing(), TOP + BOTTOM, "https://tool.example/privacy",
]


@pytest.mark.parametrize("text", TEXTS)
def test_the_rest_of_the_listing_is_what_it_was(monkeypatch, text):
    with_record = _dump(StoreListingExtractor().extract_from_metadata({"title": "Tool", "privacy_policy": text}))
    monkeypatch.setattr(store_listing_extractor.privacy_section, "read", lambda _: None)
    without = _dump(StoreListingExtractor().extract_from_metadata({"title": "Tool", "privacy_policy": text}))

    assert with_record.pop("privacy_section") and without.pop("privacy_section") is None
    assert with_record == without


def test_a_listing_saved_without_the_record_says_nothing_about_the_section():
    listing = StoreListingExtractor().extract_from_metadata({"privacy_policy": collects_nothing()})
    saved = listing.model_dump(mode="json")
    assert saved.pop("privacy_section")["state"] == "no_collection_stated"
    again = StoreListing.model_validate(saved)

    assert again.privacy_section is None
    assert again.model_dump(mode="json")["privacy_section"] is None


# Every state, and a record that a reader could take for a finding or a declared type.
RECORDS = [
    None,
    privacy_section.not_read(),
    *(privacy_section.read(text) for text in TEXTS),
    {"state": "types_declared", "data_types": ["auth_info", "website_content", "BLOCK"]},
]
FOUND = {
    "nothing": ([], []),
    "a traced flow": ([], [FLOW_RULE]),
    "a rule that blocks": ([CODE_RULE], []),
}
LISTINGS = {
    "page with types": {**crafted_scan.LISTING, "privacy_policy": declares("Location")},
    "page with no collection": {**crafted_scan.LISTING, "privacy_policy": collects_nothing()},
    "page with a policy link": crafted_scan.LISTING,
    "upload": None,
}


def _scans(monkeypatch, found, listing):
    """The same scan with each record in turn: its outcomes."""
    findings, flows = ([crafted_scan.raw_finding(rule) for rule in rules] for rules in FOUND[found])
    outcomes = []
    for record in RECORDS:
        for name in ("read", "not_read"):
            monkeypatch.setattr(store_listing_extractor.privacy_section, name, lambda *_, record=record: record)
        javascript = crafted_scan.analyzer_output(findings, flows, files=2)
        outcomes.append(crafted_scan.scan(javascript=javascript, listing=LISTINGS[listing]))
        assert outcomes[-1].bundle["store_listing"]["privacy_section"] == record
    return outcomes


@pytest.mark.parametrize("listing", LISTINGS)
@pytest.mark.parametrize("found", FOUND)
def test_the_record_moves_nothing(monkeypatch, found, listing):
    outcomes = _scans(monkeypatch, found, listing)
    for part in ("verdict", "row", "areas", "signals", "matched", "conditions", "deciding"):
        assert all(getattr(outcome, part) == getattr(outcomes[0], part) for outcome in outcomes), part


@pytest.mark.parametrize("listing", LISTINGS)
def test_the_rules_decide_a_saved_scan_the_same_with_and_without_the_record(monkeypatch, listing):
    def decided(bundle):
        result, errors = decision_refresh.evaluate_saved_rules(bundle, "saved")
        return [(rule.rule_id, rule.verdict, rule.explanation) for rule in result.rule_results], errors

    outcomes = _scans(monkeypatch, "nothing", listing)
    bundles = [json.loads(json.dumps(outcome.bundle, default=str)) for outcome in outcomes]
    older = json.loads(json.dumps(bundles[-1]))
    older["store_listing"].pop("privacy_section")

    assert all(decided(bundle) == decided(older) for bundle in bundles)


def test_the_record_is_named_only_where_it_is_made_and_where_it_is_left_out():
    named = {
        path.relative_to(code_map.SRC).as_posix()
        for path in code_map.SRC.rglob("*.py")
        if re.search(r"(?:^|[^\w.])privacy_section\b(?! import)", path.read_text(encoding="utf-8"), re.MULTILINE)
    }
    assert named == {
        "governance/schemas.py",
        "governance/store_listing_extractor.py",
        "api/retired_score_fields.py",
    }


def _names(value):
    """Every key in a served answer, at any depth."""
    if isinstance(value, dict):
        return set(value).union(*(_names(child) for child in value.values()))
    if isinstance(value, list):
        return set().union(*(_names(child) for child in value))
    return set()


def test_no_served_answer_holds_the_record():
    bundle = crafted_scan.scan(listing=LISTINGS["page with types"]).bundle
    assert bundle["store_listing"]["privacy_section"]["state"] == "types_declared"
    report = {"governance_bundle": bundle, "summary": {"governance_bundle": bundle}}
    served = {
        "report": strip_report(report),
        "list": strip_rows({"scans": [report]}, "scans"),
        "batch": strip_batch({"a": report}),
        "enforcement": strip_enforcement({"bundle": bundle}),
    }

    for form, answer in served.items():
        assert "privacy_section" not in _names(answer) and "store_listing" in _names(answer), form
        assert "privacy_section" not in json.dumps(answer, default=str), form
    # What is served of the listing is what was served before.
    kept = dict(bundle["store_listing"])
    kept.pop("privacy_section")
    assert served["report"]["governance_bundle"]["store_listing"] == kept
