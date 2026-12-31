"""Two critical rules count for Security in a package with one script too."""

import pytest

from extension_shield.scoring.gates import ONE_SCRIPT_CRITICAL_RULES
from tests.rules import code_map, crafted_scan
from tests.scoring.test_ordinary_requests import READ, analyzed, opened

RULES = ("c2.exfiltration.decoded_code_execution", "c2.exfiltration.dynamic_script_loading")


def test_the_list_keeps_step_with_the_critical_rules():
    critical = {
        rule_id.split(".")[-1] for rule_id, rule in code_map.code_rules().items()
        if rule["severity"] == "CRITICAL"
    }
    # A read goes by the gate that pairs it with a send.
    assert ONE_SCRIPT_CRITICAL_RULES == critical - {"password_extraction"}
    assert ONE_SCRIPT_CRITICAL_RULES == {rule_id.split(".")[-1] for rule_id in RULES}


@pytest.mark.parametrize("files", [1, 2])
@pytest.mark.parametrize("rule", RULES)
def test_security_blocks_whatever_the_number_of_scripts(rule, files):
    result = analyzed((rule, READ), files=files)
    outcome = crafted_scan.scan(javascript=result)
    assert (outcome.verdict, outcome.row) == ("BLOCK", "R3")
    assert (outcome.areas["security"], outcome.areas["governance"]) == ("block", "block")
    assert opened(result) == "BLOCK"


@pytest.mark.parametrize("rule", ["cookie.theft.document_cookie_access", "banking.exfil.generic_channels"])
def test_an_older_report_with_one_script_goes_by_the_rule_not_the_saved_severity(rule):
    result = analyzed((rule, READ), files=1)
    assert opened(analyzed((rule, READ), files=1, critical=rule)) == opened(result) != "BLOCK"
