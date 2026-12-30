"""The ATT&CK tags of the bundled code rules (ADR 0008, §2.8).

A tag is our own reading of a technique's page, not MITRE's label for the rule.
No verdict reads it.
"""

import re

import pytest
import yaml

from tests.rules import code_map

TAGS = {
    rule["id"]: rule["metadata"]["mitre"]
    for path in code_map.RULE_FILES.values()
    for rule in yaml.safe_load(path.read_text(encoding="utf-8"))["rules"]
    if "mitre" in rule.get("metadata", {})
}
ROWS = {row["id"]: row for row in code_map.load_register()["rules"]}

# Techniques that ATT&CK has replaced, each with the one its page leads to now.
REPLACED = {"T1562": "T1685"}

# Compared with the pages of the techniques on 2026-12-30.
COMPARED = {
    "banking.auto_transfer.silent_payment": ["T1657"],
    "banking.csp.disable_or_weaken": ["T1685"],
    "banking.ext.webrequest.redirect": ["T1557", "T1565"],
    "c2.exfiltration.url_and_userid": ["T1041", "T1217"],
    "tracking.persistent_user_id": ["T1592.004"],
}


@pytest.mark.parametrize("rule_id", sorted(TAGS))
def test_every_tag_is_well_formed_and_none_is_replaced(rule_id):
    tags = TAGS[rule_id]
    assert tags and len(set(tags)) == len(tags)
    assert all(re.fullmatch(r"T\d{4}(\.\d{3})?", tag) for tag in tags)
    assert not [tag for tag in tags if tag.split(".")[0] in REPLACED]


@pytest.mark.parametrize("rule_id", sorted(COMPARED))
def test_a_compared_rule_names_the_techniques_that_fit_it(rule_id):
    assert TAGS[rule_id] == COMPARED[rule_id]
    # The page its register row cites is one of them.
    cited = {key.removeprefix("attack-") for key in ROWS[rule_id]["sources"] if key.startswith("attack-")}
    assert cited <= set(TAGS[rule_id])
