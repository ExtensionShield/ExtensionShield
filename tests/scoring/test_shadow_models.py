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


def _weighted(update, table_decides):
    """The weighted-score chain: a practice model while the table decides, else live."""
    models = update["shadow_decisions"]["models"]
    return models["weighted_score"] if table_decides else models["current"]


def _expected(table_decides, *, weighted, table, local_only):
    """Practice verdicts as each mode records them."""
    expected = {
        "current": table if table_decides else weighted,
        "local_only": local_only,
        "decision_table": table,
    }
    if table_decides:
        expected["weighted_score"] = weighted
    return expected


def test_clean_package_is_allowed_by_every_model(scan, decision_mode):
    update = scan(_pack())
    assert _verdicts(update) == _expected(
        decision_mode, weighted="ALLOW", table="ALLOW", local_only="ALLOW"
    )
    agrees = {"local_only": True, "decision_table": True}
    if decision_mode:
        agrees["weighted_score"] = True
    assert update["shadow_decisions"]["agrees_with_current"] == agrees


def test_the_deciding_chain_is_live_and_the_other_is_practice(scan, decision_mode):
    """Five warnings on a stale listing: the two chains disagree, so the mode shows."""
    update = scan(_pack(warnings=5, last_updated="2023-01-01"))
    models = update["shadow_decisions"]["models"]
    decision = update["governance_bundle"]["decision"]
    assert models["decision_table"]["verdict"] == "ALLOW"
    assert _weighted(update, decision_mode)["authority"] == "score_threshold"
    assert _weighted(update, decision_mode)["verdict"] == "NEEDS_REVIEW"
    if decision_mode:
        assert models["current"]["authority"] == decision["final_authority"] == "table_pass"
        assert update["governance_verdict"] == "ALLOW"
        assert decision["deciding_row"] == models["decision_table"]["deciding_row"]
    else:
        assert "weighted_score" not in models
        assert decision["final_authority"] == "score_threshold"
        assert update["governance_verdict"] == decision["final_verdict"] == "NEEDS_REVIEW"
        for field in ("deciding_row", "policy_version", "assessments"):
            assert field not in decision
    assert update["governance_bundle"]["decision_table"]["authoritative"] is decision_mode


def test_current_model_copies_the_live_verdict(scan, decision_mode):
    update = scan(_pack(warnings=5, last_updated="2023-01-01"))
    live = update["governance_bundle"]["decision"]
    current = update["shadow_decisions"]["models"]["current"]
    assert current["verdict"] == live["final_verdict"] == update["governance_verdict"]
    assert current["authority"] == live["final_authority"]
    assert current["overall"] == update["governance_bundle"]["scoring_v2"]["overall_score"]


def test_update_age_decides_only_in_the_weighted_score_model(scan, decision_mode):
    """Five warnings pass; on a stale listing only the weighted score reviews them."""
    assert _weighted(scan(_pack(warnings=5)), decision_mode)["verdict"] == "ALLOW"
    update = scan(_pack(warnings=5, last_updated="2023-01-01"))
    assert _verdicts(update) == _expected(
        decision_mode, weighted="NEEDS_REVIEW", table="ALLOW", local_only="ALLOW"
    )
    reasons = _weighted(update, decision_mode)["reasons"]
    assert any("below threshold" in reason for reason in reasons)


def test_local_only_drops_listing_and_derived_factors(scan):
    local = scan(_pack())["shadow_decisions"]["models"]["local_only"]
    assert local["dropped_factors"] == [
        "ChromeStats",
        "Consistency",
        "Maintenance",
        "ToSViolations",
        "Webstore",
    ]


def test_local_only_score_ignores_rating_and_update_age(scan):
    # Install count still reaches the score through the Obfuscation factor's
    # popularity discount (normalize_entropy); that is a separate correction.
    good = scan(_pack(warnings=2))["shadow_decisions"]["models"]["local_only"]
    bad = scan(_pack(warnings=2, rating_avg=1.5, last_updated="2022-01-01"))
    bad = bad["shadow_decisions"]["models"]["local_only"]
    assert (good["security"], good["overall"]) == (bad["security"], bad["overall"])


def test_many_warnings_still_reach_review_by_score_but_not_by_the_table(scan, decision_mode):
    """The threshold-only case: no gate, complete coverage, a pile of low findings."""
    update = scan(_pack(warnings=16))
    assert _verdicts(update) == _expected(
        decision_mode, weighted="NEEDS_REVIEW", table="ALLOW", local_only="NEEDS_REVIEW"
    )
    disagrees = "weighted_score" if decision_mode else "decision_table"
    assert update["shadow_decisions"]["agrees_with_current"][disagrees] is False


def test_a_blocking_gate_blocks_in_every_model(scan, decision_mode):
    update = scan(_pack(critical=True))
    assert set(_verdicts(update).values()) == {"BLOCK"}
    assert update["governance_verdict"] == "BLOCK"


def test_incomplete_coverage_is_reviewed_in_every_model(scan, decision_mode):
    update = scan(_pack(coverage="partial"))
    assert set(_verdicts(update).values()) == {"NEEDS_REVIEW"}
    # The coverage cap carries into the local-only score.
    models = update["shadow_decisions"]["models"]
    assert models["local_only"]["overall"] <= models["current"]["overall"]


def test_layer_formula_matches_the_engine(scan):
    """With every factor kept, the practice formula reproduces the engine's score."""
    pack = _pack(warnings=3, rating_avg=2.5, last_updated="2023-01-01")
    result = ScoringEngine().calculate_scores(signal_pack=pack, manifest=make_test_manifest())
    layers = (result.security_layer, result.privacy_layer, result.governance_layer)
    scores = [shadow._layer_score(layer.factors) for layer in layers]
    assert shadow._overall(*scores) == result.base_overall
    assert scores == [layer.score for layer in layers]  # no gate fired, so no penalty


def test_practice_results_are_not_in_the_report(scan, decision_mode):
    update = scan(_pack(warnings=5, last_updated="2023-01-01"))
    bundle = dict(update["governance_bundle"])
    # The bundle stores the table's record under one key, marked as the verdict
    # only while the table decides.
    stored = bundle.pop("decision_table")
    assert stored == {
        "authoritative": decision_mode,
        **update["shadow_decisions"]["models"]["decision_table"],
    }
    for value in (bundle, update["governance_report"]):
        text = json.dumps(value, default=str)
        assert "shadow" not in text and "decision_table" not in text and "local_only" not in text


def test_a_failure_in_practice_mode_does_not_touch_the_live_verdict(scan, monkeypatch, decision_mode):
    def boom(*args, **kwargs):
        raise RuntimeError("practice mode broke")

    monkeypatch.setattr(shadow, "_local_only_scores", boom)
    update = scan(_pack())
    assert update["shadow_decisions"] is None
    assert update["governance_verdict"] == "ALLOW"


def test_a_failing_decision_table_fails_safely(scan, monkeypatch, decision_mode):
    """While the table decides, a scan without it has no verdict and is never an ALLOW.
    On rollback the weighted score still decides and the table is only practice."""
    expected = scan(_pack())

    def boom(**kwargs):
        raise RuntimeError("table broke")

    monkeypatch.setattr(shadow.decision_table, "evaluate", boom)
    update = scan(_pack())
    if decision_mode:
        assert update["governance_verdict"] == "ERROR"
        assert update["governance_bundle"] is None
    else:
        assert update["governance_verdict"] == expected["governance_verdict"] == "ALLOW"
        assert (
            update["governance_bundle"]["decision"]
            == expected["governance_bundle"]["decision"]
        )
        assert "decision_table" not in update["governance_bundle"]


def test_the_table_records_its_row_policy_and_evidence(scan, decision_mode):
    table = scan(_pack(critical=True))["shadow_decisions"]["models"]["decision_table"]
    assert (table["verdict"], table["deciding_row"]) == ("BLOCK", "R3")
    assert table["policy_version"].startswith("0+")
    security = next(a for a in table["assessments"] if a["dimension"] == "security")
    assert security["level"] == "violation" and security["coverage"] == "complete"
    finding = next(f for f in table["findings"] if f["id"] in security["deciding"])
    assert finding["claim"] == "critical_code_pattern" and finding["grant"] is True
    assert finding["basis"] == "static_indicator" and finding["examples"] == ["bg.js:1"]


def test_listing_reputation_never_moves_the_table(scan, decision_mode):
    good = scan(_pack(warnings=5))
    bad = scan(_pack(warnings=5, rating_avg=1.2, last_updated="2022-01-01"))
    assert _weighted(good, decision_mode)["verdict"] != _weighted(bad, decision_mode)["verdict"]
    good, bad = good["shadow_decisions"]["models"], bad["shadow_decisions"]["models"]
    assert good["decision_table"] == bad["decision_table"]
    # The live verdict follows the listing only on the rollback path.
    assert (good["current"]["verdict"] == bad["current"]["verdict"]) is decision_mode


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


def test_practice_results_are_stored_beside_the_scan_not_in_it(tmp_path, scan, decision_mode):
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
    if decision_mode:
        assert comparison["transitions"] == {
            "weighted_score": {"ALLOW->NEEDS_REVIEW": 1},
            "local_only": {"ALLOW->ALLOW": 1},
            "decision_table": {"ALLOW->ALLOW": 1},
        }
        assert {c["model"] for c in comparison["changes"]} == {"weighted_score"}
    else:
        assert comparison["transitions"] == {
            "local_only": {"NEEDS_REVIEW->ALLOW": 1},
            "decision_table": {"NEEDS_REVIEW->ALLOW": 1},
        }
        assert {c["model"] for c in comparison["changes"]} == {"local_only", "decision_table"}
    assert all(c["scan_id"] == "a" for c in comparison["changes"])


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
