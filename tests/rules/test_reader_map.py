"""The register names every reader of a rule and the claims it reaches.

ADR 0008, §2.17. tests/rules/code_map.py works the same map out from the code.
A change to a rule, a gate list, a word search or a label that moves the map
fails here until the register row says so.
"""

import re

import pytest

from tests.rules import code_map

ROWS = {row["id"]: row for row in code_map.load_register()["rules"]}
CODE_ROWS = {rule_id: row for rule_id, row in ROWS.items() if rule_id in code_map.code_rules()}
RULEPACK_ROWS = {rule_id: row for rule_id, row in ROWS.items() if rule_id in code_map.rulepack_rules()}
GATE_ROWS = {rule_id: row for rule_id, row in ROWS.items() if "conditions" in row}

# Ids in tests that are no rule of today: retired ones, and made-up ones.
OTHER_IDS = {
    "tests/governance/test_cws_limited_use_r2_review.py": {"CWS_LIMITED_USE::R10"},
    "tests/governance/test_governance_advisory_override.py": {"ENTERPRISE_GOV_BASELINE::R8"},
    "tests/scoring/test_protected_service_block.py": {"credential.theft.password_input_hooks"},
    "tests/test_report_generator_sast.py": {"c2.exfiltration.websocket"},
    "tests/workflow/test_commercial_provider_removal.py": {
        "CWS_LIMITED_USE::R10", "ENTERPRISE_GOV_BASELINE::R8",
    },
}

# A full code-rule id: two or more dotted lower-case parts after a rule family.
FAMILIES = sorted({rule_id.split(".")[0] for rule_id in CODE_ROWS})
CODE_ID = re.compile(r"(?<![\w./-])(?:%s)(?:\.[a-z0-9_]+){1,2}(?![\w./(-])" % "|".join(FAMILIES))
RULEPACK_ID = re.compile(r"(?:CWS_LIMITED_USE|ENTERPRISE_GOV_BASELINE|PROTECTED_SERVICE_AUTOMATION)::R\d+")


@pytest.mark.parametrize("rule_id", sorted(ROWS))
def test_the_row_names_every_reader(rule_id):
    if rule_id in GATE_ROWS:
        assert "readers" not in ROWS[rule_id]
        return
    assert ROWS[rule_id].get("readers", {}) == code_map.readers(rule_id)


@pytest.mark.parametrize("rule_id", sorted(ROWS))
def test_the_row_names_every_claim(rule_id):
    row = ROWS[rule_id]
    if rule_id in CODE_ROWS:
        assert row["claims"] == code_map.claims(rule_id)
        assert row["today"] == code_map.strongest_today(rule_id)
    elif rule_id in RULEPACK_ROWS:
        assert row["claims"] == code_map.rulepack_claim(rule_id)
    elif rule_id in code_map.TRIAL_RULES:
        assert row["claims"] == {}
    else:
        assert row["claims"] == code_map.condition_claims(row["conditions"])


@pytest.mark.parametrize("rule_id", sorted(CODE_ROWS))
def test_a_rule_held_only_by_the_leftover_rule_says_so(rule_id):
    reached = {claim for found in code_map.claims(rule_id).values() for claim in found}
    leftover = bool(reached) and all(c.startswith("unclassified_code_finding.") for c in reached)
    assert ROWS[rule_id].get("leftover_rule_only", False) == leftover


def test_gate_lists_and_labels_name_known_rules():
    known = {code_map.suffix(rule_id) for rule_id in CODE_ROWS}
    named = set().union(*code_map.GATE_LISTS.values(), *code_map.report_labels().values())
    assert named <= known


def test_tests_name_live_rules():
    for path, text in code_map.test_texts().items():
        unknown = (set(CODE_ID.findall(text)) | set(RULEPACK_ID.findall(text))) - set(ROWS)
        assert unknown == OTHER_IDS.get(path, set()), path
