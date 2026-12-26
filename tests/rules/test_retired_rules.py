"""Removed rules: their ids are never used again, and older reports lose their findings.

ADR 0008, §2.12.
"""

import copy
import json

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
    code = analyzer_output([raw_finding("banking.auto_transfer.silent_payment", prefix=PREFIX)])
    outcome = scan(javascript=code)
    assert outcome.verdict == "BLOCK"
    report = _saved(outcome, code)
    monkeypatch.setattr(
        retired, "RETIRED_CODE_RULES", frozenset({"banking.auto_transfer.silent_payment"}),
    )
    refresh_governance_decision(report)
    assert report["governance_bundle"]["decision"]["final_verdict"] == "BLOCK"
    assert report["rescan_needed"] is True


def test_a_saved_report_loses_the_findings_of_a_retired_rulepack_rule(monkeypatch):
    """The rule is named in `rule_id`, inside a `claim`, inside a finding `id` and in lists."""
    rule_id = "CWS_LIMITED_USE::R2"
    report = json.loads(SAVED_REPORT.read_text(encoding="utf-8"))
    table = report["governance_bundle"]["decision_table"]
    claims = [f["claim"] for f in table["findings"]]
    assert f"rulepack.review:{rule_id}" in claims

    monkeypatch.setattr(retired, "_RETIRED_IDS", retired._RETIRED_IDS | {rule_id})
    clean = retired.strip_retired_provider(report)
    after = clean["governance_bundle"]["decision_table"]
    assert [f["claim"] for f in after["findings"]] == [
        c for c in claims if c != f"rulepack.review:{rule_id}"
    ]
    # Prose that quotes the rule is rebuilt by the replay, so only ids are looked for here.
    named = [t for t in _names(clean, rule_id) if t.endswith(rule_id) or "#" in t]
    assert not named
