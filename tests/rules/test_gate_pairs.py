"""Each gate condition and rulepack rule against a bad example and a harmless twin.

ADR 0008, §2.6. The pairs are crafted manifests, code findings and listings
(tests/rules/gate_cases.py), run through the governance step a scan uses. They
record what each rule does today.
"""

import pytest

from tests.rules import code_map
from tests.rules.crafted_scan import scan
from tests.rules.gate_cases import GATES, RULEPACK_RULES

ROWS = {row["id"]: row for row in code_map.load_register()["rules"]}
CASES = {**GATES, **RULEPACK_RULES}


def _matched(rule_id, outcome):
    if rule_id in RULEPACK_RULES:
        return rule_id in outcome.matched
    return bool(set(ROWS[rule_id]["conditions"]) & outcome.conditions)


def test_an_empty_package_matches_nothing():
    outcome = scan()
    assert (outcome.verdict, outcome.matched, outcome.conditions) == ("ALLOW", set(), set())


def test_every_gate_and_rulepack_rule_has_a_pair():
    needed = {rule_id for rule_id, row in ROWS.items() if row["kind"] == "question"}
    waiting = {e["rule"] for e in code_map.load_exceptions()["exceptions"] if e.get("no_pair")}
    assert set(CASES) == needed - waiting
    for rule_id in CASES:
        assert ROWS[rule_id]["fixtures"] == "tests/rules/gate_cases.py", rule_id


@pytest.mark.parametrize("rule_id", sorted(CASES))
def test_the_bad_example_matches(rule_id):
    outcome = scan(**CASES[rule_id][0])
    assert _matched(rule_id, outcome)
    # The area's level is at least what the row says one match gives.
    row = ROWS[rule_id]
    if rule_id in RULEPACK_RULES:
        reached = code_map.RESULTS.index(outcome.areas["governance"])
        assert reached >= code_map.RESULTS.index(row["today"])


@pytest.mark.parametrize("rule_id", sorted(CASES))
def test_the_harmless_twin_does_what_the_register_says(rule_id):
    hit = _matched(rule_id, scan(**CASES[rule_id][1]))
    assert ROWS[rule_id]["twin"] == ("matches" if hit else "quiet")
