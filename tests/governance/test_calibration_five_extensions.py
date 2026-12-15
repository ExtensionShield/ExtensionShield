"""End-to-end calibration regression for the five local-SQLite calibration cases.

Runs the REAL rules engine + rulepacks + the decision table (the chain
governance_nodes runs; the weighted score that decided before it was removed in
phase 7.6) to lock the audited verdicts:

  - Sweezy Cursors  : V2 ALLOW  + only advisory hygiene signals -> stays ALLOW
  - Bulk Image      : V2 REVIEW + dataflow/endpoint (no declaration) -> REVIEW, NOT BLOCK
  - Page Marker     : V2 REVIEW + undisclosed endpoint             -> REVIEW, NOT BLOCK
  - BookSeeker      : V2 REVIEW + undisclosed endpoint             -> REVIEW, NOT BLOCK
  - Indian Visa     : V2 BLOCK  (concrete SAST behavior gate)      -> BLOCK

Guards two prior fixes: CWS_LIMITED_USE::R4 must be NEEDS_REVIEW (not BLOCK), and
advisory policy-hygiene rules (broad host / obfuscation-minification) must never
escalate a clean V2 ALLOW. The rulepack checks are what still matter: the table
reads the same rule results.
"""
from pathlib import Path

from extension_shield.governance.rules_engine import RulesEngine
from extension_shield.governance.signal_pack import SastFindingNormalized
from extension_shield.scoring import decision_table
from extension_shield.scoring.gates import GateResult

RULEPACKS_DIR = Path(__file__).resolve().parents[2] / "src" / "extension_shield" / "governance" / "rulepacks"


def _sig(t):
    return {"type": t}


def _run(signals, declared_parties=None, declared_categories=None, *, gates=(), findings=()):
    """Evaluate the rulepacks then decide with the table, exactly as
    governance_nodes does (advisory rules are surfaced as notes, never escalate)."""
    rulepacks, errors = RulesEngine.load_rulepacks_with_report(str(RULEPACKS_DIR))
    engine = RulesEngine(rulepacks, load_errors=errors)
    rr = engine.evaluate(
        scan_id="calib",
        facts={},
        signals=signals,
        store_listing={
            "extraction": {"status": "ok"},
            "declared_third_parties": declared_parties or [],
            "declared_data_categories": declared_categories or [],
        },
        context={"rulepacks": ["CWS_LIMITED_USE", "ENTERPRISE_GOV_BASELINE"]},
    )
    baseline_block = [r.recommended_action or r.explanation
                      for r in rr.rule_results if r.verdict == "BLOCK" and not r.advisory]
    fd, _, _ = decision_table.evaluate(
        extension_id="a" * 32,
        gate_results=list(gates),
        rule_results=rr.rule_results,
        sast_findings=list(findings),
        subject_id="sha256:" + "ab" * 32,
        coverage_gaps=[],
    )
    return fd, rr, baseline_block


def test_sweezy_advisory_only_stays_allow():
    # Broad host + minification/obfuscation only -> all advisory -> V2 ALLOW wins.
    fd, rr, blocks = _run([_sig("HOST_PERMS_BROAD"), _sig("OBFUSCATION")])
    assert fd.verdict.value == "ALLOW"
    assert blocks == []


def test_bulk_image_dataflow_is_review_not_block():
    # Real Bulk Image DID declare data categories (so R3 does not fire); with a
    # dataflow trace + undisclosed third parties + broad host and V2 REVIEW, the
    # verdict is REVIEW, never BLOCK.
    fd, rr, blocks = _run(
        [_sig("DATAFLOW_TRACE"), _sig("ENDPOINT_FOUND"), _sig("HOST_PERMS_BROAD")],
        declared_categories=["activity"],
    )
    assert fd.verdict.value == "NEEDS_REVIEW"
    # No rule may hard-BLOCK a disclosure gap without concrete dangerous behavior.
    assert blocks == []
    r4 = next((r for r in rr.rule_results if r.rule_id == "CWS_LIMITED_USE::R4"), None)
    assert r4 is not None and r4.verdict == "NEEDS_REVIEW"


def test_page_marker_undisclosed_endpoint_is_review():
    fd, _, blocks = _run([_sig("ENDPOINT_FOUND")])
    assert fd.verdict.value == "NEEDS_REVIEW"  # evidence-backed (an endpoint was found)
    assert blocks == []


def test_indian_visa_concrete_behavior_stays_block():
    # A concrete V2 hard gate (remote-code + secret-read + exfil) blocks regardless
    # of governance rules — the authoritative reason is the behavior gate.
    gate = GateResult(
        gate_id="CRITICAL_SAST", decision="BLOCK", triggered=True, confidence=0.9,
        reasons=["Reads password fields and loads remote code"],
        conditions={"critical_match": ["r.eval"]},
    )
    finding = SastFindingNormalized(
        check_id="r.eval", file_path="bg.js", line_number=10, severity="CRITICAL",
        message="", code_snippet="code();",
    )
    fd, _, _ = _run(
        [], declared_categories=["activity"], declared_parties=["backend"],
        gates=[gate], findings=[finding],
    )
    assert fd.verdict.value == "BLOCK"
    assert fd.authority == "table_violation"


def test_r4_is_review_not_block_in_rulepack():
    rulepacks, _ = RulesEngine.load_rulepacks_with_report(str(RULEPACKS_DIR))
    cws = next(rp for rp in rulepacks if rp.get("rulepack_id") == "CWS_LIMITED_USE")
    r4 = next(r for r in cws["rules"] if r["rule_id"] == "CWS_LIMITED_USE::R4")
    assert r4["verdict"] == "NEEDS_REVIEW"
