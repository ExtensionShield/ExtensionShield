"""A served report names every file of the package as it is, whatever the name reads like."""

import copy

import pytest

from extension_shield.governance import retired_evidence
from extension_shield.governance.retired_evidence import RETIRED_CODE_RULES, strip_retired_provider
from tests.rules import code_map

RETIRED_RULE, LIVE_RULE = min(RETIRED_CODE_RULES), min(code_map.code_rules())
NAMES = ("content.js", sorted(retired_evidence._RETIRED_IDS)[0], RETIRED_RULE, "virus-total-client.js")
FINDING = {"check_id": LIVE_RULE, "extra": {"message": "A finding"}}


@pytest.mark.parametrize("name", NAMES)
@pytest.mark.parametrize("part", ("governance_bundle", "summary"))
def test_a_report_keeps_every_file_name(part, name):
    files = {name: [FINDING], "other.js": []}
    report = {part: {
        **{field: files for field in retired_evidence._FILE_MAPS},
        **{field: [name, "other.js"] for field in retired_evidence._FILE_LISTS},
        "evidence": [{field: name for field in retired_evidence._FILE_VALUES}],
    }}
    saved = copy.deepcopy(report)

    served = strip_retired_provider(report)
    assert served == report == saved
    for field in retired_evidence._FILE_MAPS | retired_evidence._FILE_LISTS:
        assert served[part][field] is not report[part][field]


@pytest.mark.parametrize("name", NAMES)
def test_the_coverage_of_the_data_flow_run_keeps_every_file_name(name):
    coverage = {"flow_coverage": {
        "roles": {name: ["content"]},
        "bundle_modules": {name: [[[1, 2], [0, 5]], [[7, 8], [6, 9]]]},
        "traced": {"part": 1, "examples": [{"file": name, "read": "part", "why": ["rule_time"]}]},
    }}
    assert strip_retired_provider(coverage) == coverage


@pytest.mark.parametrize("name", NAMES)
def test_a_finding_of_a_removed_rule_goes_from_a_file_of_any_name(name):
    old = {"check_id": RETIRED_RULE}
    for field in retired_evidence._FILE_MAPS:
        assert strip_retired_provider({field: {name: [old, FINDING]}}) == {field: {name: [FINDING]}}


@pytest.mark.parametrize("part", ("governance_bundle", "summary"))
def test_the_code_line_of_a_finding_stays_as_it_is(part):
    finding = {"check_id": LIVE_RULE, "extra": {"lines": "fetch('https://www.virustotal.com/api')"}}
    report = {part: {field: {"content.js": [finding]} for field in retired_evidence._SAST_FILE_MAPS}}
    assert strip_retired_provider(report) == report


def test_a_removed_rule_still_goes_from_a_list_of_rules():
    assert strip_retired_provider({"matched_rules": [RETIRED_RULE, LIVE_RULE]}) == {"matched_rules": [LIVE_RULE]}
