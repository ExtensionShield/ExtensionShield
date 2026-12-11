"""Practice mode: candidate decision models run on the same evidence as the live one."""

import json

import pytest

from extension_shield.api.database import Database
from extension_shield.api.scan_history import summarize_shadow
from extension_shield.governance.signal_pack import CODE_INVENTORY_VERSION, SastSignalPack
from extension_shield.scoring import shadow
from extension_shield.scoring.engine import ScoringEngine
from extension_shield.workflow.governance_nodes import governance_node
from tests.scoring.utils import (
    add_webstore_stats,
    make_min_signal_pack,
    make_sast_finding,
    make_test_manifest,
)

GOOD_LISTING = dict(
    installs=500_000,
    rating_avg=4.8,
    rating_count=5000,
    has_privacy_policy=True,
    last_updated="2026-11-20",
)


def _pack(*, warnings=0, critical=False, coverage="complete", **listing):
    pack = make_min_signal_pack(extension_id="abcd" * 8)
    pack.sast = SastSignalPack(
        files_scanned=12,
        confidence=0.9,
        coverage_state=coverage,
        coverage_version=CODE_INVENTORY_VERSION,
        code_files=12,
        unanalyzed_files=0 if coverage == "complete" else 3,
    )
    findings = [
        make_sast_finding(check_id=f"rule-{i}", file_path=f"a{i}.js", severity="WARNING")
        for i in range(warnings)
    ]
    if critical:
        findings.append(make_sast_finding(check_id="eval", file_path="bg.js", severity="CRITICAL"))
    pack.sast.deduped_findings = findings
    add_webstore_stats(pack, **{**GOOD_LISTING, **listing})
    return pack


@pytest.fixture
def scan(monkeypatch):
    def run(pack):
        monkeypatch.setattr(
            "extension_shield.workflow.governance_nodes.SignalPackBuilder.build",
            lambda *args, **kwargs: pack,
        )
        state = {"workflow_id": "practice-test", "manifest_data": make_test_manifest()}
        return governance_node(state).update

    return run


def _verdicts(update):
    return {name: m["verdict"] for name, m in update["shadow_decisions"]["models"].items()}


def _expected(*, table):
    """Practice verdicts as a scan records them: the table decides the live one."""
    return {"current": table, "decision_table": table}


def test_clean_package_is_allowed_by_every_model(scan):
    update = scan(_pack())
    assert _verdicts(update) == _expected(table="ALLOW")
    assert update["shadow_decisions"]["agrees_with_current"] == {"decision_table": True}


def test_the_table_is_live_and_the_weighted_chain_is_not_recorded(scan):
    """Five warnings on a stale listing: the table decides; no weighted-score model
    is recorded since 0.5.0."""
    update = scan(_pack(warnings=5, last_updated="2023-01-01"))
    models = update["shadow_decisions"]["models"]
    decision = update["governance_bundle"]["decision"]
    assert models["decision_table"]["verdict"] == "ALLOW"
    assert set(models) == {"current", "decision_table"}
    assert models["current"]["authority"] == decision["final_authority"] == "table_pass"
    assert update["governance_verdict"] == "ALLOW"
    assert decision["deciding_row"] == models["decision_table"]["deciding_row"]
    assert update["governance_bundle"]["decision_table"]["authoritative"] is True


def test_current_model_copies_the_live_verdict(scan):
    update = scan(_pack(warnings=5, last_updated="2023-01-01"))
    live = update["governance_bundle"]["decision"]
    current = update["shadow_decisions"]["models"]["current"]
    assert current["verdict"] == live["final_verdict"] == update["governance_verdict"]
    assert current["authority"] == live["final_authority"]
    assert current["overall"] == update["governance_bundle"]["scoring_v2"]["overall_score"]


def test_update_age_does_not_decide(scan):
    """Five warnings pass, on a fresh or a stale listing."""
    assert _verdicts(scan(_pack(warnings=5))) == _expected(table="ALLOW")
    update = scan(_pack(warnings=5, last_updated="2023-01-01"))
    assert _verdicts(update) == _expected(table="ALLOW")


def test_many_warnings_do_not_reach_review_by_count(scan):
    """The former threshold-only case: no gate, complete coverage, many low findings."""
    update = scan(_pack(warnings=16))
    assert _verdicts(update) == _expected(table="ALLOW")


def test_a_blocking_gate_blocks_in_every_model(scan):
    update = scan(_pack(critical=True))
    assert set(_verdicts(update).values()) == {"BLOCK"}
    assert update["governance_verdict"] == "BLOCK"


def test_incomplete_coverage_is_reviewed_in_every_model(scan):
    update = scan(_pack(coverage="partial"))
    assert set(_verdicts(update).values()) == {"NEEDS_REVIEW"}


def test_practice_results_are_not_in_the_report(scan):
    update = scan(_pack(warnings=5, last_updated="2023-01-01"))
    bundle = dict(update["governance_bundle"])
    # The bundle stores the table's record under one key, marked as the verdict.
    stored = bundle.pop("decision_table")
    assert stored == {
        "authoritative": True,
        **update["shadow_decisions"]["models"]["decision_table"],
    }
    for value in (bundle, update["governance_report"]):
        text = json.dumps(value, default=str)
        assert "shadow" not in text and "decision_table" not in text


def test_a_failure_in_practice_mode_does_not_touch_the_live_verdict(scan, monkeypatch):
    def boom(*args, **kwargs):
        raise RuntimeError("practice mode broke")

    monkeypatch.setattr(shadow, "_summary", boom)
    update = scan(_pack())
    assert update["shadow_decisions"] is None
    assert update["governance_verdict"] == "ALLOW"


def test_a_failing_decision_table_fails_safely(scan, monkeypatch):
    """A scan without the table has no verdict and is never an ALLOW."""

    def boom(**kwargs):
        raise RuntimeError("table broke")

    monkeypatch.setattr(shadow.decision_table, "evaluate", boom)
    update = scan(_pack())
    assert update["governance_verdict"] == "ERROR"
    assert update["governance_bundle"] is None


def test_the_table_records_its_row_policy_and_evidence(scan):
    table = scan(_pack(critical=True))["shadow_decisions"]["models"]["decision_table"]
    assert (table["verdict"], table["deciding_row"]) == ("BLOCK", "R3")
    assert table["policy_version"].startswith("0+")
    security = next(a for a in table["assessments"] if a["dimension"] == "security")
    assert security["level"] == "violation" and security["coverage"] == "complete"
    finding = next(f for f in table["findings"] if f["id"] in security["deciding"])
    assert finding["claim"] == "critical_code_pattern" and finding["grant"] is True
    assert finding["basis"] == "static_indicator" and finding["examples"] == ["bg.js:1"]


def test_listing_reputation_never_moves_the_table(scan):
    good = scan(_pack(warnings=5))
    bad = scan(_pack(warnings=5, rating_avg=1.2, last_updated="2022-01-01"))
    # The listing still moves the deprecated scores...
    assert (
        good["governance_bundle"]["scoring_v2"]["overall_score"]
        != bad["governance_bundle"]["scoring_v2"]["overall_score"]
    )
    good, bad = good["shadow_decisions"]["models"], bad["shadow_decisions"]["models"]
    assert good["decision_table"] == bad["decision_table"]
    # The live verdict does not follow the listing.
    assert good["current"]["verdict"] == bad["current"]["verdict"]


# -- storage and the comparison table ----------------------------------------


def _result(verdict):
    return {
        "extension_id": "abcd" * 8,
        "status": "completed",
        "timestamp": "2026-12-07T00:00:00+00:00",
        "source": "webstore",
        "manifest": {"version": "1.0.0"},
        "scoring_v2": {"overall_score": 90, "decision": verdict},
        "governance_bundle": {"decision": {"final_verdict": verdict}},
    }


def test_practice_results_are_stored_beside_the_scan_not_in_it(tmp_path, scan):
    db = Database(str(tmp_path / "t.db"))
    update = scan(_pack(warnings=5, last_updated="2023-01-01"))
    result = _result("NEEDS_REVIEW")
    db.save_scan_result(result)
    db.record_scan(
        result, scan_id="a", started_at="2026-12-07T00:00:00Z", shadow=update["shadow_decisions"]
    )
    db.record_scan(_result("ALLOW"), scan_id="b", started_at="2026-12-07T00:01:00Z")

    current = db.scan_history.get_current_report("cws:" + "abcd" * 8, with_result=True)
    assert "shadow" not in json.dumps(current["result"])
    assert "shadow" not in json.dumps(db.get_scan_result("abcd" * 8), default=str)

    comparison = db.scan_history.shadow_comparison()
    assert comparison["scans"] == 1  # the scan without practice results is not counted
    # From the live verdict to each practice model.
    assert comparison["transitions"] == {"decision_table": {"ALLOW->ALLOW": 1}}
    assert comparison["changes"] == []


def test_existing_history_table_gains_the_column(tmp_path):
    import sqlite3

    path = str(tmp_path / "old.db")
    Database(path)
    conn = sqlite3.connect(path)
    conn.execute("ALTER TABLE scan_records DROP COLUMN shadow")
    conn.commit()
    conn.close()
    db = Database(path)  # the build with practice mode opens the older database
    outcome = db.record_scan(
        _result("ALLOW"), scan_id="a", started_at="2026-12-07T00:00:00Z", shadow={"models": {}}
    )
    assert outcome is not None


def test_summary_counts_agreement_too():
    records = [
        {"models": {"current": {"verdict": "BLOCK"}, "decision_table": {"verdict": "BLOCK"}}},
        {"models": {"current": {"verdict": "ALLOW"}, "decision_table": {"verdict": "ALLOW"}}},
        {"not": "a shadow record"},
    ]
    assert summarize_shadow(records) == {
        "scans": 2,
        "transitions": {"decision_table": {"BLOCK->BLOCK": 1, "ALLOW->ALLOW": 1}},
        "changes": [],
    }


def test_local_only_and_weighted_score_are_retired(scan):
    """local_only rebuilt layer scores the table never reads (0.4.0); weighted_score
    was the weighted chain resolve() no longer has (0.5.0)."""
    record = scan(_pack(warnings=3))["shadow_decisions"]
    assert record["shadow_version"] == "0.5.0"
    assert "local_only" not in record["models"]
    assert "weighted_score" not in record["models"]
    assert not hasattr(shadow, "_local_only_scores")


def test_stored_results_from_earlier_versions_are_still_summarized():
    """A 0.4.0 record keeps weighted_score; the summary reads it like any model."""
    record = {
        "shadow_version": "0.4.0",
        "scan_id": "old",
        "models": {
            "current": {"verdict": "ALLOW", "reasons": []},
            "decision_table": {"verdict": "ALLOW"},
            "weighted_score": {"verdict": "NEEDS_REVIEW", "reasons": ["below threshold"]},
        },
    }
    summary = summarize_shadow([record])
    assert summary["transitions"] == {
        "decision_table": {"ALLOW->ALLOW": 1},
        "weighted_score": {"ALLOW->NEEDS_REVIEW": 1},
    }
    assert [(c["scan_id"], c["model"]) for c in summary["changes"]] == [("old", "weighted_score")]
