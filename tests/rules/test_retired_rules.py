"""Removed rules: their ids are never used again, and older reports lose their findings.

ADR 0008, §2.12.
"""

import copy
import json
import re

import pytest

from extension_shield.api.payload_helpers import refresh_governance_decision
from extension_shield.governance import retired_evidence as retired
from tests.rules import code_map
from tests.rules.crafted_scan import MANIFEST, analyzer_output, raw_finding, scan

SAVED_REPORT = code_map.ROOT / "tests/governance/fixtures/report_stored_with_model_answers.json"
PREFIX = "src.extension_shield.config."
STANDS_IN = "c2.exfiltration.periodic_beacon"
STAYS = "banking.csp.disable_or_weaken"


def _saved(outcome, javascript):
    """The crafted scan as a stored report."""
    bundle = copy.deepcopy(outcome.bundle)
    return {
        "extension_id": bundle["signal_pack"].get("extension_id"),
        "extension_name": "Tool",
        "status": "completed",
        "manifest": copy.deepcopy(MANIFEST),
        "governance_bundle": bundle,
        "scoring_v2": copy.deepcopy(bundle["scoring_v2"]),
        "sast_results": copy.deepcopy(javascript),
    }


def _strings(value):
    if isinstance(value, dict):
        for key, child in value.items():
            yield key
            yield from _strings(child)
    elif isinstance(value, list):
        for child in value:
            yield from _strings(child)
    elif isinstance(value, str):
        yield value


def _names(payload, rule_id):
    return [text for text in _strings(payload) if rule_id in text]


def test_a_retired_id_is_never_used_again():
    rules = set(code_map.code_rules()) | set(code_map.rulepack_rules())
    rows = {row["id"] for row in code_map.load_register()["rules"]}
    listed = {entry["rule"] for entry in code_map.load_exceptions()["exceptions"]}
    for rule_id in rules | rows | listed:
        assert not retired.is_retired_code_rule(rule_id), rule_id
        assert not retired.is_retired_evidence(rule_id), rule_id


@pytest.mark.parametrize("value, hit", [
    ("rule.one", True),
    ("src.config.rule.one", True),
    ("rule.one.more", False),
    ("other_rule.one", False),
    ("one", False),
    (None, False),
])
def test_an_id_matches_whole_with_or_without_a_path(monkeypatch, value, hit):
    monkeypatch.setattr(retired, "RETIRED_CODE_RULES", frozenset({"rule.one"}))
    assert retired.is_retired_code_rule(value) is hit


@pytest.mark.parametrize("prefix", ["", PREFIX])
def test_a_replay_with_a_retired_code_rule_matches_a_fresh_scan_without_it(monkeypatch, prefix):
    kept = raw_finding(STAYS, at=400, prefix=prefix)
    with_it = analyzer_output([raw_finding(STANDS_IN, prefix=prefix), kept])
    without = analyzer_output([kept])
    saved, fresh = scan(javascript=with_it), scan(javascript=without)
    assert (saved.areas, saved.signals) != (fresh.areas, fresh.signals)
    report, expected = _saved(saved, with_it), _saved(fresh, without)

    monkeypatch.setattr(retired, "RETIRED_CODE_RULES", frozenset({STANDS_IN}))
    for _ in range(2):  # A served report can be read back and replayed.
        for payload in (report, expected):
            refresh_governance_decision(payload, detail=True)
        assert not _names(report, STANDS_IN)
        assert _names(report, STAYS)
        assert "rescan_needed" not in report
        mine, theirs = report["governance_bundle"], expected["governance_bundle"]
        for field in ("final_verdict", "final_reasons", "deciding_row", "assessments"):
            assert mine["decision"][field] == theirs["decision"][field], field
        assert mine["signal_pack"]["sast"] == theirs["signal_pack"]["sast"]
        assert (
            [s["type"] for s in mine["signals"]["signals"]]
            == [s["type"] for s in theirs["signals"]["signals"]]
        )
        assert report["decision_table"]["findings"] == expected["decision_table"]["findings"] != []


def test_a_saved_block_from_a_retired_rule_stays_until_the_rescan(monkeypatch):
    code = analyzer_output([raw_finding("c2.exfiltration.decoded_code_execution", prefix=PREFIX)])
    outcome = scan(javascript=code)
    assert outcome.verdict == "BLOCK"
    report = _saved(outcome, code)
    monkeypatch.setattr(
        retired, "RETIRED_CODE_RULES", frozenset({"c2.exfiltration.decoded_code_execution"}),
    )
    refresh_governance_decision(report)
    assert report["governance_bundle"]["decision"]["final_verdict"] == "BLOCK"
    assert report["rescan_needed"] is True


def _claims(report):
    table = report["governance_bundle"]["decision_table"]
    return {finding["claim"].split(":", 1)[-1] for finding in table["findings"]}


def test_a_saved_report_loses_the_findings_of_retired_rulepack_rules():
    """A saved report names a rule in `rule_id`, inside a `claim`, inside a finding `id`
    with its hash, and in lists of ids."""
    report = json.loads(SAVED_REPORT.read_text(encoding="utf-8"))
    gone = {rule_id for rule_id in _claims(report) if retired.is_retired_evidence(rule_id)}
    assert "ENTERPRISE_GOV_BASELINE::R5" in gone

    clean = retired.strip_retired_provider(report)
    assert _claims(clean) == _claims(report) - gone != set()
    # Prose that quotes a rule is rebuilt by the replay, so only ids are looked for here.
    for rule_id in retired._RETIRED_IDS:
        assert not [t for t in _names(clean, rule_id) if t.endswith(rule_id) or f"{rule_id}#" in t]


def test_the_served_copy_of_that_report_names_no_retired_rule():
    report = json.loads(SAVED_REPORT.read_text(encoding="utf-8"))
    refresh_governance_decision(report, detail=True)
    named = {rule_id for rule_id in retired._RETIRED_IDS if "::R" in rule_id}
    text = json.dumps(report)
    assert not [rule_id for rule_id in named if re.search(re.escape(rule_id) + r"(?!\d)", text)]


@pytest.mark.parametrize("rule_id", sorted(retired.RETIRED_CODE_RULES))
@pytest.mark.parametrize("prefix", ["", PREFIX])
def test_a_saved_report_loses_the_findings_of_retired_code_rules(rule_id, prefix):
    code = analyzer_output([raw_finding(rule_id, prefix=prefix), raw_finding(STAYS, at=400, prefix=prefix)])
    report = _saved(scan(javascript=code), code)
    assert _names(report, rule_id)
    refresh_governance_decision(report, detail=True)
    assert not _names(report, rule_id) and _names(report, STAYS)


@pytest.mark.parametrize("damage", [
    {"counts_by_severity": ["ERROR"]}, {"raw_findings": "none"}, {"deduped_findings": [{"check_id": STANDS_IN}]},
])
def test_a_damaged_report_with_a_retired_rule_is_never_allowed(monkeypatch, damage):
    code = analyzer_output([raw_finding(STANDS_IN)])
    report = _saved(scan(javascript=code), code)
    report["governance_bundle"]["signal_pack"]["sast"].update(damage)
    monkeypatch.setattr(retired, "RETIRED_CODE_RULES", frozenset({STANDS_IN}))
    refresh_governance_decision(report)
    assert report["governance_bundle"]["decision"]["final_verdict"] == "NEEDS_REVIEW"
