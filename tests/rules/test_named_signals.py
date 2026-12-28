"""The named signals are set by the rule that matched, not by the words of its text.

ADR 0008, §2.17. EXPECTED holds every code rule that sets one. A code rule that is
not in it sets none. No rulepack rule reads these signals yet.
"""

import json
import re

import pytest

from extension_shield.governance.signal_extractor import NAMED_SIGNAL_RULES, SignalExtractor
from tests.rules import code_map
from tests.rules.crafted_scan import analyzer_output, raw_finding, scan

EXPECTED = {
    "banking.auto_transfer.silent_payment": "SENDS_TO_NETWORK",
    "banking.exfil.generic_channels": "SENDS_TO_NETWORK",
    "banking.form_hijack.submit_intercept": "SENDS_TO_NETWORK",
    "banking.third_party.external_address": "SENDS_TO_NETWORK",
    "banking.third_party.external_api_calls": "SENDS_TO_NETWORK",
    "c2.exfiltration.fetch_credentials_include": "SENDS_TO_NETWORK",
    "c2.exfiltration.periodic_beacon": "SENDS_TO_NETWORK",
    "c2.exfiltration.url_and_userid": "SENDS_TO_NETWORK",
    "c2.exfiltration.websocket_connection": "SENDS_TO_NETWORK",
    "c2.infrastructure.fallback_loop": "SENDS_TO_NETWORK",
    "flow.page_data.sent_to_extension": "TRACED_FLOW",
    "flow.page_data.sent_to_network": "TRACED_FLOW",
}

# The text of a call that sends a request, as a rule's pattern writes it.
NETWORK_CALL = re.compile(r"\bfetch\b|XMLHttpRequest|sendBeacon|WebSocket|new Image")
# Its pattern matches new versions of these functions, not a call to one.
REPLACES_THE_FUNCTIONS = {"banking.net_sniff.override_fetch_xhr"}


@pytest.mark.parametrize("prefix", ["", "src.extension_shield.config."])
@pytest.mark.parametrize("rule_id", sorted(code_map.code_rules()))
def test_each_rule_sets_the_signal_in_the_table(rule_id, prefix):
    found = [raw_finding(rule_id, prefix=prefix)]
    flow = code_map.code_rules()[rule_id]["file"] == "flow"
    outcome = scan(javascript=analyzer_output(**{"flows" if flow else "findings": found}))
    named = {
        s["type"]: s["description"]
        for s in outcome.bundle["signals"]["signals"] if s["type"] in NAMED_SIGNAL_RULES
    }
    expected = {EXPECTED[rule_id]: f"Set by {rule_id}"} if rule_id in EXPECTED else {}
    assert named == expected


def test_the_send_list_holds_each_rule_whose_pattern_is_a_network_call():
    patterns = {
        rule_id: json.dumps({k: v for k, v in rule.items() if k.startswith("pattern")})
        for rule_id, rule in code_map.code_rules().items() if rule["file"] != "flow"
    }
    calls = {rule_id for rule_id, text in patterns.items() if NETWORK_CALL.search(text)}
    assert calls - REPLACES_THE_FUNCTIONS == NAMED_SIGNAL_RULES["SENDS_TO_NETWORK"]


def test_the_named_signals_come_last_so_the_other_ids_stay():
    pack = code_map.pack_of(
        [code_map.finding("c2.exfiltration.periodic_beacon")],
        flows=[code_map.finding("flow.page_data.sent_to_network")],
    )
    found = SignalExtractor().extract_from_signal_pack(pack).signals
    assert [s.signal_id for s in found] == [f"sig_{n:03d}" for n in range(1, len(found) + 1)]
    assert [s.type for s in found][-2:] == ["SENDS_TO_NETWORK", "TRACED_FLOW"]
    assert not {s.type for s in found[:-2]} & set(NAMED_SIGNAL_RULES)
