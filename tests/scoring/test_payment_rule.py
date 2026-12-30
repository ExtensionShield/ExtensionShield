"""A request to a payment address gives Needs review.

The code shows the request, not whether the person confirmed it. The tests of
ordinary requests cover this rule too.
"""

from tests.rules import crafted_scan
from tests.scoring.test_ordinary_requests import CLOSE, READ, analyzed, opened

RULE = "banking.auto_transfer.silent_payment"


def test_a_match_beside_an_unusual_domain_is_reviewed():
    result = analyzed((RULE, READ), ("suspicious.random_domain_pattern", CLOSE))
    assert crafted_scan.scan(javascript=result).verdict == opened(result) == "NEEDS_REVIEW"


# The case that became stricter with decision version 2.14.0: Needs review before, Block now.
def test_a_form_read_close_to_its_request_blocks_with_one_script():
    places = ("form_serialization", READ), (RULE, CLOSE)
    result = analyzed(*places, files=1)
    assert crafted_scan.scan(javascript=result).verdict == opened(result) == "BLOCK"
    # A report from before this version saved the match as critical.
    assert opened(analyzed(*places, files=1, critical=RULE)) == "BLOCK"
