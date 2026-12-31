"""A list of servers gives Needs review. It is no request, so it pairs with no read."""

import pytest

from tests.rules import crafted_scan
from tests.scoring.test_ordinary_requests import CLOSE, READ, analyzed, opened

RULE = "c2.infrastructure.server_list"


@pytest.mark.parametrize("files", [1, 2])
def test_a_match_alone_is_reviewed(files):
    outcome = crafted_scan.scan(javascript=analyzed((RULE, READ), files=files))
    assert (outcome.verdict, outcome.row) == ("NEEDS_REVIEW", "R4")
    assert outcome.areas["security"] == "review"
    assert not {c for c in outcome.conditions if c.startswith("PURPOSE_MISMATCH.")}


def test_a_form_read_close_to_a_list_is_reviewed():
    result = analyzed(("form_serialization", READ), (RULE, CLOSE))
    assert crafted_scan.scan(javascript=result).verdict == opened(result) == "NEEDS_REVIEW"


def test_a_form_read_close_to_a_request_blocks_with_a_list_beside_it():
    result = analyzed(("form_serialization", READ), ("fetch_credentials_include", CLOSE), (RULE, CLOSE))
    assert crafted_scan.scan(javascript=result).verdict == opened(result) == "BLOCK"


@pytest.mark.parametrize("files, verdict", [(1, "NEEDS_REVIEW"), (2, "BLOCK")])
def test_an_older_report_keeps_the_severity_it_saved(files, verdict):
    assert opened(analyzed((RULE, READ), files=files, critical=RULE)) == verdict
