"""Rules whose match is an ordinary request.

A match alone gives Needs review. Next to a read, it counts as every other
request does.
"""

import pytest

from extension_shield.governance.decision_refresh import DECISION_VERSION
from tests.api.test_decision_table_fields import _row
from tests.api.test_table_replay_decoupled import _served
from tests.rules import crafted_scan
from tests.scoring.test_evidence_bundles import _state

RULES = (
    "c2.exfiltration.url_and_userid", "c2.infrastructure.fallback_loop",
    "banking.auto_transfer.silent_payment",
)
READ, CLOSE, FAR = 100, 300, 50_000


@pytest.fixture(params=RULES)
def rule(request):
    return request.param


def analyzed(*places, files=1, critical=None):
    """The analyzer's result for matches at these places in one script."""
    findings = [crafted_scan.raw_finding(rule_id, at=at) for rule_id, at in places]
    for finding in findings:
        if finding["check_id"] == critical:
            finding["extra"]["severity"] = "CRITICAL"
    return crafted_scan.analyzer_output(findings, files=files)


def opened(result):
    """The verdict of a saved report with this result, decided again when it is opened."""
    state = _state()
    state["analysis_results"]["javascript_analysis"] = result
    served = _served(_row(state))
    assert served["governance_bundle"]["decision"]["decision_version"] == DECISION_VERSION
    return served["final_verdict"]


@pytest.mark.parametrize("files", [1, 2])
def test_a_match_alone_is_reviewed(rule, files):
    outcome = crafted_scan.scan(javascript=analyzed((rule, READ), files=files))
    assert (outcome.verdict, outcome.row) == ("NEEDS_REVIEW", "R4")
    assert outcome.areas["security"] == "review"
    assert not {c for c in outcome.conditions if c.startswith("PURPOSE_MISMATCH.")}


@pytest.mark.parametrize("files", [1, 2])
def test_a_form_read_close_to_its_request_blocks(rule, files):
    outcome = crafted_scan.scan(
        javascript=analyzed(("form_serialization", READ), (rule, CLOSE), files=files)
    )
    assert (outcome.verdict, outcome.row) == ("BLOCK", "R3")
    assert "PURPOSE_MISMATCH.secret_sent" in outcome.conditions


# Two cases that moved when the first of these rules became an ordinary request,
# one in each direction (decision version 2.11.0).
def test_a_form_read_close_to_another_request_blocks_with_its_request_far_away(rule):
    result = analyzed(("form_serialization", READ), ("fetch_credentials_include", CLOSE), (rule, FAR))
    assert crafted_scan.scan(javascript=result).verdict == opened(result) == "BLOCK"


def test_a_form_read_close_to_its_request_is_reviewed_with_a_timed_request_far_away(rule):
    result = analyzed(("form_serialization", READ), (rule, CLOSE), ("periodic_beacon", FAR))
    assert crafted_scan.scan(javascript=result).verdict == opened(result) == "NEEDS_REVIEW"


@pytest.mark.parametrize("files, verdict", [(1, "NEEDS_REVIEW"), (2, "BLOCK")])
def test_an_older_report_keeps_the_severity_it_saved(rule, files, verdict):
    assert opened(analyzed((rule, READ), files=files, critical=rule)) == verdict
