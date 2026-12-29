"""A request close to typed keys or a password read always counts as a send."""

import pytest

from extension_shield.governance.decision_refresh import DECISION_VERSION
from extension_shield.governance.signal_pack import SignalPack
from extension_shield.scoring import gates
from tests.api.test_decision_table_fields import _row
from tests.api.test_table_replay_decoupled import _served
from tests.core.test_bundle_modules import APART, BUNDLES, LISTEN, SEND, TOGETHER, fill, package
from tests.core.test_semgrep_arguments import requires_semgrep
from tests.rules import crafted_scan
from tests.scoring.test_evidence_bundles import _state

TYPED = sorted(gates._PM_TYPED)
REQUESTS = sorted(gates._PM_CREDENTIALED_SEND | gates._PM_SUSPICIOUS_EXTERNAL)
OTHER_SENDS = sorted(gates._PM_EXFIL - gates._PM_NOT_A_SEND)

# Made-up code: a request on a timer, and a form sent to the extension's own server.
TIMED = "setInterval(() => { fetch('/health'); }, 60000);"
FORM = "fetch('/save', { method: 'POST', credentials: 'include', body: new FormData(document.forms[0]) });"
FAR_APART = "let steps = 0;\n" + "steps += 1;\n" * 400


def analyzed(read, request, other, *, request_at=300, request_in="content.js", modules=None):
    """The analyzer's result for a read, a request, and another send in another file."""
    result = crafted_scan.analyzer_output([
        crafted_scan.raw_finding(read, at=100),
        crafted_scan.raw_finding(request, path=request_in, at=request_at),
        crafted_scan.raw_finding(other, path="background.js", at=90_000),
    ])
    if modules:
        held = zip(([100, 120], [request_at, request_at + 20]), modules)
        result["flow_coverage"]["bundle_modules"] = {"content.js": [list(pair) for pair in held]}
    return result


def pair_of(read):
    """The gate's conditions for this read: sent, and read in a package that sends."""
    kind = "keys" if read in gates._PM_KEY_CAPTURE else "secret"
    return f"PURPOSE_MISMATCH.{kind}_sent", f"PURPOSE_MISMATCH.{kind}_with_send"


def sends_named(outcome):
    """The rules the gate names as evidence of a send."""
    pack = SignalPack.model_validate(outcome.bundle["signal_pack"])
    results = gates.HardGates().evaluate_all(pack, crafted_scan.MANIFEST)
    return next(gate for gate in results if gate.gate_id == "PURPOSE_MISMATCH").conditions["network_send"]


@pytest.mark.parametrize("read", TYPED)
@pytest.mark.parametrize("place", [{}, {"modules": TOGETHER}], ids=["one file", "one module"])
def test_a_request_close_to_the_read_blocks(read, place):
    sent, _ = pair_of(read)
    for request in REQUESTS:
        for other in OTHER_SENDS:
            outcome = crafted_scan.scan(javascript=analyzed(read, request, other, **place))
            assert (outcome.verdict, outcome.row) == ("BLOCK", "R3"), (request, other)
            assert sent in outcome.conditions, (request, other)
            assert sends_named(outcome) == sorted([request, other])


@pytest.mark.parametrize("read", TYPED)
@pytest.mark.parametrize(
    "place",
    [{"request_at": 50_000}, {"request_in": "background.js"}, {"modules": APART}],
    ids=["far apart", "two files", "two modules"],
)
def test_a_request_in_another_part_of_the_code_does_not_pair(read, place):
    sent, with_send = pair_of(read)
    for request in REQUESTS:
        for other in OTHER_SENDS:
            outcome = crafted_scan.scan(javascript=analyzed(read, request, other, **place))
            assert with_send in outcome.conditions and sent not in outcome.conditions, (request, other)
            assert sends_named(outcome) == [other]
            if read in gates._PM_KEY_CAPTURE:
                assert (outcome.verdict, outcome.row) == ("NEEDS_REVIEW", "R4"), (request, other)


@pytest.mark.parametrize("request_rule", REQUESTS)
def test_a_form_and_its_own_request_are_reviewed(request_rule):
    sent, with_send = pair_of("form_serialization")
    for other in OTHER_SENDS:
        outcome = crafted_scan.scan(javascript=analyzed("form_serialization", request_rule, other))
        assert (outcome.verdict, outcome.row) == ("NEEDS_REVIEW", "R4"), other
        assert with_send in outcome.conditions and sent not in outcome.conditions, other


def test_each_read_pairs_with_the_send_close_to_it():
    outcome = crafted_scan.scan(javascript=crafted_scan.analyzer_output([
        crafted_scan.raw_finding("keylogger", at=100),
        crafted_scan.raw_finding("websocket_connection", at=300),
        crafted_scan.raw_finding("form_serialization", path="background.js", at=100),
        crafted_scan.raw_finding("periodic_beacon", path="background.js", at=300),
    ]))
    assert {"PURPOSE_MISMATCH.keys_sent", "PURPOSE_MISMATCH.secret_sent"} <= outcome.conditions


LISTENER_AND_REQUEST = "keylogger", "fetch_credentials_include", "periodic_beacon"


def test_a_request_without_a_position_does_not_pair():
    result = analyzed(*LISTENER_AND_REQUEST)
    for finding in result["sast_findings"]["content.js"]:
        del finding["start"]["offset"], finding["end"]["offset"]
    outcome = crafted_scan.scan(javascript=result)
    assert (outcome.verdict, outcome.row) == ("NEEDS_REVIEW", "R4")
    assert "PURPOSE_MISMATCH.keys_sent_unplaced" not in outcome.conditions


@pytest.mark.parametrize("modules, verdict", [(None, "BLOCK"), (TOGETHER, "BLOCK"), (APART, "NEEDS_REVIEW")])
def test_a_saved_report_is_decided_again_from_what_it_recorded(modules, verdict):
    state = _state()
    state["analysis_results"]["javascript_analysis"] = analyzed(*LISTENER_AND_REQUEST, modules=modules)
    served = _served(_row(state))
    decision = served["governance_bundle"]["decision"]
    assert (served["final_verdict"], decision["decision_version"]) == (verdict, DECISION_VERSION)
    assert "replay_status" not in decision


FILES = {
    "timed.js": TIMED,
    "listener.js": LISTEN,
    "request.js": SEND,
    "keys sent.js": LISTEN + SEND,
    "keys sent, timed.js": LISTEN + SEND + FAR_APART + TIMED,
    "listener, request.js": LISTEN + FAR_APART + SEND,
    "form.js": FORM,
    **{f"apart {number}.js": fill(form, LISTEN, SEND) for number, form in enumerate(BUNDLES.values())},
    **{f"together {number}.js": fill(form, LISTEN + SEND, "") for number, form in enumerate(BUNDLES.values())},
}
CLOSE = [["keys sent.js"], ["keys sent, timed.js"], *([name] for name in FILES if name.startswith("together"))]
FAR_OR_FORM = [
    ["listener.js"], ["listener.js", "request.js"], ["listener, request.js"], ["form.js"],
    *([name] for name in FILES if name.startswith("apart")),
]


@pytest.fixture(scope="module")
def outcome_of(tmp_path_factory):
    """The outcome of a package with some of the FILES and the timed request, from one real run."""
    manifest, result = package(tmp_path_factory.mktemp("package"), FILES)

    def outcome(names):
        found = {name: result["sast_findings"][name] for name in {*names, "timed.js"}}
        return crafted_scan.scan(manifest, javascript={**result, "sast_findings": found, "flow_findings": {}})

    return outcome


@requires_semgrep
@pytest.mark.parametrize("names", CLOSE, ids=", ".join)
def test_typed_keys_close_to_a_request_block(outcome_of, names):
    outcome = outcome_of(names)
    assert (outcome.verdict, outcome.row) == ("BLOCK", "R3")
    assert "PURPOSE_MISMATCH.keys_sent" in outcome.conditions


@requires_semgrep
@pytest.mark.parametrize("names", FAR_OR_FORM, ids=", ".join)
def test_typed_keys_far_from_a_request_or_a_form_are_reviewed(outcome_of, names):
    outcome = outcome_of(names)
    assert (outcome.verdict, outcome.row) == ("NEEDS_REVIEW", "R4")
    assert {"PURPOSE_MISMATCH.keys_with_send", "PURPOSE_MISMATCH.secret_with_send"} & outcome.conditions
