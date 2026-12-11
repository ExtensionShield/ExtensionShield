"""The API must self-heal a stale governance final_verdict on read.

governance_bundle.decision carries a decision_version. When it is missing/stale
(the row was persisted before a decision-logic change), upgrade_legacy_payload
recomputes the final verdict deterministically from the bundle's own inputs so
the API never serves a stale verdict — even when scoring_v2 is already current
(the two are versioned independently). This mirrors the scoring_version
self-heal and is what /api/scan/trigger's cached path cannot do on its own.
"""

import copy

import pytest

from extension_shield.api.payload_helpers import (
    needs_rescan,
    refresh_governance_decision,
    rescan_needed,
)
from extension_shield.governance.decision_refresh import (
    _INCOMPLETE_REASON,
    DECISION_VERSION,
    recompute_final_decision,
)
from extension_shield.scoring.decision import ALLOW_SCOPE_NOTE, RESCAN_NEEDED, OrgPolicy
from extension_shield.scoring.stored_block import SCORING_VERSION, WEIGHTS_VERSION


def _bundle(
    *,
    signals,
    declared_categories,
    overall,
    security=90,
    stale_final="BLOCK",
    decision_version=None,
):
    decision = {"final_verdict": stale_final, "final_authority": "stale", "final_reasons": []}
    if decision_version is not None:
        decision["decision_version"] = decision_version
    return {
        "signals": {"signals": [{"type": t} for t in signals]},
        "store_listing": {
            "extraction": {"status": "ok"},
            "declared_third_parties": [],
            "declared_data_categories": declared_categories or [],
        },
        "facts": {},
        "context": {"rulepacks": ["CWS_LIMITED_USE", "ENTERPRISE_GOV_BASELINE"]},
        "scoring_v2": {
            "overall_score": overall,
            "security_score": security,
            "privacy_score": 90,
            "governance_score": 90,
            "overall_confidence": 0.85,
            "decision": "ALLOW",
            "gate_results": [],
            "scoring_version": SCORING_VERSION,
            "weights_version": WEIGHTS_VERSION,
            "coverage_cap_applied": False,
        },
        "decision": decision,
    }


def _payload(bundle):
    return {
        "extension_id": "selfhealtestextensionidxxxxxxxx",
        "governance_bundle": bundle,
        "scoring_v2": bundle["scoring_v2"],
    }


def _stored(monkeypatch, pack):
    """A stored report with its saved signal pack, as a scan writes it."""
    from tests.api.stored_scan import stored_scan

    return stored_scan(monkeypatch, pack)


def _served(row):
    refresh_governance_decision(row)
    decision = row["governance_bundle"]["decision"]
    return row["final_verdict"], row["decision_authority"], decision.get("replay_status")


def test_advisory_only_findings_add_no_review_reason():
    """Stored-report replay without the table (``recompute_final_decision``), in
    resolve()'s baseline mode: advisory rules neither block nor add a reason."""
    payload = _payload(
        _bundle(
            signals=["HOST_PERMS_BROAD", "OBFUSCATION"],
            declared_categories=[],
            overall=89,
            stale_final="NEEDS_REVIEW",
        )
    )
    decision = recompute_final_decision(payload["governance_bundle"])
    assert decision["final_verdict"] == "NEEDS_REVIEW"
    assert decision["final_authority"] == "rescan_required"
    assert decision["final_reasons"] == [RESCAN_NEEDED, _INCOMPLETE_REASON]


def test_selfheal_corrects_stale_block_from_downgraded_rule():
    # Dataflow + undeclared categories: old code hard-BLOCKed (R3 BLOCK), current
    # code reviews. Stale BLOCK must be refreshed to NEEDS_REVIEW.
    payload = _payload(
        _bundle(signals=["DATAFLOW_TRACE"], declared_categories=[], overall=90, stale_final="BLOCK")
    )
    changed = refresh_governance_decision(payload)
    assert changed is True
    assert payload["governance_bundle"]["decision"]["final_verdict"] == "NEEDS_REVIEW"


def test_a_replay_without_the_table_never_allows_or_stamps_a_version():
    """A complete record whose stored decision was a score_pass ALLOW: replayed
    without the table it is reviewed, marked incomplete and not stamped."""
    bundle = _bundle(
        signals=["HOST_PERMS_BROAD"],
        declared_categories=[],
        overall=89,
        stale_final="ALLOW",
        decision_version=DECISION_VERSION,
    )
    bundle["decision"].update(
        final_authority="score_pass",
        final_reasons=[
            "No blocking issue in the checks performed. Overall score: 89/100",
            ALLOW_SCOPE_NOTE,
        ],
        insufficient_data=False,
    )
    payload = _payload(bundle)

    assert recompute_final_decision(payload["governance_bundle"]) == {
        "final_verdict": "NEEDS_REVIEW",
        "final_authority": "rescan_required",
        "final_reasons": [RESCAN_NEEDED, _INCOMPLETE_REASON],
        "insufficient_data": False,
        "replay_status": "incomplete",
    }


def test_missing_inputs_require_review_of_stored_block():
    # Historical BLOCK without its evidence requires manual review.
    payload = {
        "extension_id": "x",
        "governance_bundle": {"decision": {"final_verdict": "BLOCK", "final_authority": "stale"}},
    }
    changed = refresh_governance_decision(payload)
    assert changed is True
    assert payload["governance_bundle"]["decision"]["final_verdict"] == "NEEDS_REVIEW"
    assert payload["governance_bundle"]["decision"]["replay_status"] == "incomplete"


def test_no_governance_bundle_is_noop():
    assert refresh_governance_decision({"extension_id": "x"}) is False
    assert refresh_governance_decision(None) is False


def test_summary_bundle_replay_updates_all_final_aliases():
    bundle = _bundle(signals=[], declared_categories=[], overall=89, stale_final="ALLOW")
    scan = {
        "final_verdict": "ALLOW",
        "governance_verdict": "ALLOW",
        "decision_authority": "stale",
        "summary": {"governance_bundle": bundle, "governance_verdict": "NEEDS_REVIEW"},
    }

    assert refresh_governance_decision(scan) is True
    assert scan["final_verdict"] == scan["governance_verdict"] == "NEEDS_REVIEW"
    assert scan["final_authority"] == scan["decision_authority"] == "rescan_required"
    assert scan["final_reasons"] == scan["governance_bundle"]["decision"]["final_reasons"]
    assert scan["summary"]["governance_verdict"] == "NEEDS_REVIEW"
    assert scan["governance_bundle"]["decision"]["replay_status"] == "incomplete"


def test_legacy_coverage_cap_at_80_survives_cached_decision_refresh():
    reason = "SAST coverage missing; score capped at 80"
    bundle = _bundle(
        signals=[],
        declared_categories=[],
        overall=80,
        stale_final="ALLOW",
        decision_version="2.1.0",
    )
    bundle["scoring_v2"].update(
        decision="NEEDS_REVIEW", coverage_cap_applied=True, coverage_cap_reason=reason
    )
    payload = _payload(bundle)

    refresh_governance_decision(payload)

    # Saved without its pack: not decided from the saved scores or caps, and not served.
    assert payload["governance_bundle"]["decision"]["final_verdict"] == "NEEDS_REVIEW"
    assert reason in payload["final_reasons"]
    assert payload["final_reasons"][0].startswith("Rescan needed")
    assert not needs_rescan(payload) and rescan_needed(payload)


@pytest.mark.parametrize("legacy_source", ["nested", "top"])
def test_legacy_coverage_flag_without_text_still_requires_review(legacy_source):
    bundle = _bundle(signals=[], declared_categories=[], overall=80, stale_final="ALLOW")
    payload = _payload(bundle)
    payload["scoring_v2"] = dict(bundle["scoring_v2"])
    bundle["scoring_v2"].pop("coverage_cap_applied")
    source = bundle["scoring_v2"] if legacy_source == "nested" else payload["scoring_v2"]
    source["coverage_cap_applied"] = True

    assert refresh_governance_decision(payload) is True
    assert payload["governance_verdict"] == "NEEDS_REVIEW"
    assert "decision_version" not in payload["governance_bundle"]["decision"]
    assert not needs_rescan(payload) and rescan_needed(payload)


def test_current_nested_coverage_takes_precedence_over_stale_top_level_cap():
    bundle = _bundle(signals=[], declared_categories=[], overall=80, stale_final="ALLOW")
    bundle["scoring_v2"]["coverage_review_reasons"] = []
    payload = _payload(bundle)
    payload["scoring_v2"] = {"coverage_cap_applied": True, "coverage_cap_reason": "Old coverage"}

    assert refresh_governance_decision(payload) is True
    assert payload["final_verdict"] == "NEEDS_REVIEW"
    assert "Old coverage" not in payload["final_reasons"]
    assert payload["governance_bundle"]["decision"]["replay_status"] == "incomplete"


@pytest.mark.parametrize(
    "verdict,authority", [("BLOCK", "org_block"), ("ALLOW", "org_allow_exception")]
)
def test_refresh_replaces_scoped_history_with_the_baseline(verdict, authority):
    bundle = _bundle(signals=[], declared_categories=[], overall=80, stale_final=verdict)
    bundle["scoring_v2"]["coverage_review_reasons"] = ["Coverage limited"]
    bundle["decision"].update(final_authority=authority, decision_version="2.1.0")
    before = copy.deepcopy(bundle["decision"])
    payload = _payload(bundle)
    payload.update(final_verdict=verdict, decision_authority=authority)

    assert refresh_governance_decision(payload) is True
    assert bundle["decision"] == before
    assert payload["final_verdict"] == payload["governance_verdict"] == "NEEDS_REVIEW"
    assert payload["decision_authority"] == "rescan_required"
    assert not needs_rescan(payload) and rescan_needed(payload)


@pytest.mark.parametrize(
    "block,allow,verdict,authority",
    [
        (True, True, "BLOCK", "org_block"),
        (False, True, "ALLOW", "org_allow_exception"),
        (False, False, "BLOCK", "hard_gate"),
    ],
)
def test_replay_with_supplied_org_policy_honors_resolver_precedence(
    block, allow, verdict, authority
):
    """Stored-report replay without the table: calls ``recompute_final_decision``."""
    extension_id = "synthetic-org-extension"
    bundle = _bundle(signals=[], declared_categories=[], overall=80)
    bundle["signal_pack"] = {"extension_id": extension_id}
    bundle["scoring_v2"].update(
        coverage_review_reasons=["Coverage limited"],
        gate_results=[{"gate_id": "CRITICAL_SAST", "triggered": True, "decision": "BLOCK", "reasons": ["Gate evidence"]}],
    )
    policy = OrgPolicy(
        block_ids={extension_id} if block else set(),
        allow_ids={extension_id} if allow else set(),
    )

    result = recompute_final_decision(bundle, org_policy=policy, extension_id=extension_id)

    assert result["final_verdict"] == verdict
    assert result["final_authority"] == authority


def test_unidentified_legacy_gate_block_requires_manual_review():
    bundle = _bundle(signals=[], declared_categories=[], overall=89, stale_final="BLOCK")
    bundle["decision"]["final_authority"] = "hard_gate"
    bundle["scoring_v2"].pop("gate_results")

    payload = _payload(bundle)
    assert refresh_governance_decision(payload) is True
    assert payload["final_verdict"] == "NEEDS_REVIEW"
    assert payload["governance_bundle"]["decision"]["replay_status"] == "incomplete"


@pytest.mark.parametrize("score", [0, 29, 30, 74, 75, 100])
@pytest.mark.parametrize("score_field", ["security_score", "overall_score"])
def test_saved_scores_never_decide_a_replay_without_the_table(score_field, score):
    """Formerly the score thresholds. The saved score is not read at all."""
    bundle = _bundle(signals=[], declared_categories=[], overall=90)
    bundle["scoring_v2"][score_field] = score

    result = recompute_final_decision(bundle)

    assert (result["final_verdict"], result["final_authority"]) == (
        "NEEDS_REVIEW",
        "rescan_required",
    )
    assert all("/100" not in reason for reason in result["final_reasons"])


@pytest.mark.parametrize(
    "evidence,verdict",
    [({}, "ALLOW"), ({"coverage": "partial"}, "NEEDS_REVIEW"), ({"critical": True}, "BLOCK")],
    ids=["allow", "review", "block"],
)
@pytest.mark.parametrize("score", [0, 29, 30, 74, 75])
@pytest.mark.parametrize("score_field", ["security_score", "overall_score"])
def test_served_replay_rescores_the_saved_pack_not_the_saved_scores(
    monkeypatch, evidence, verdict, score_field, score
):
    """Served-path counterpart of the test above.

    A stored report with its saved pack is scored again from that pack, so an edited
    saved score does not move the served verdict.
    """
    from tests.scoring.test_shadow_models import _pack

    row = _stored(monkeypatch, _pack(**evidence))
    written = row["governance_bundle"]["decision"]
    assert written["final_verdict"] == verdict
    for scoring in (row["scoring_v2"], row["governance_bundle"]["scoring_v2"]):
        scoring[score_field] = score

    assert _served(row) == (verdict, written["final_authority"], None)


@pytest.mark.parametrize("score", [0, 29, 30, 74, 75])
@pytest.mark.parametrize("score_field", ["security_score", "overall_score"])
def test_served_report_without_its_pack_is_not_decided_by_saved_scores(
    score_field, score
):
    """Served-path counterpart of the test above, for a report saved without its pack.

    The exact thresholds belong to the weighted chain; served, a report the API
    cannot replay goes to review whatever its saved score says.
    """
    bundle = _bundle(signals=[], declared_categories=[], overall=90)
    bundle["scoring_v2"][score_field] = score

    verdict, _, replay_status = _served(_payload(bundle))

    assert (verdict, replay_status) == ("NEEDS_REVIEW", "incomplete")


@pytest.mark.parametrize("overall", [5, 98])
def test_standalone_replay_does_not_use_pre_removal_scores(overall):
    """Stored-report replay without the table: calls ``recompute_final_decision``."""
    bundle = _bundle(signals=[], declared_categories=[], overall=overall)
    bundle["scoring_v2"].update(scoring_version="2.1.3", weights_version="v1")

    result = recompute_final_decision(bundle)

    assert result["final_verdict"] == "NEEDS_REVIEW"
    assert result["replay_status"] == "incomplete"
    assert all("/100" not in reason for reason in result["final_reasons"])


def test_retired_gate_and_coverage_cannot_override_current_independent_scoring():
    """Stored-report replay without the table: calls ``recompute_final_decision``."""
    bundle = _bundle(signals=[], declared_categories=[], overall=98, stale_final="ALLOW")
    retired_gate = {
        "gate_id": "VT_MALWARE",
        "triggered": True,
        "decision": "BLOCK",
        "confidence": 0.95,
        "reasons": ["VirusTotal reported a match"],
    }
    fallback = {
        "scoring_version": "2.1.3",
        "coverage_review_reasons": ["VirusTotal did not run"],
        "gate_results": [retired_gate],
    }
    expected = recompute_final_decision(bundle)
    assert expected["final_verdict"] == "NEEDS_REVIEW"
    assert recompute_final_decision(bundle, scoring_fallback=fallback) == expected

    bundle["scoring_v2"]["gate_results"] = [retired_gate]
    bundle["decision"].update(final_verdict="BLOCK", final_authority="hard_gate")
    result = recompute_final_decision(bundle)
    assert result["final_verdict"] == "NEEDS_REVIEW"
    assert result["replay_status"] == "incomplete"
    assert all("VirusTotal" not in reason for reason in result["final_reasons"])


@pytest.mark.parametrize("legacy", [
    {"report_view_model": {"scorecard": {"score": 98, "score_label": "LOW RISK"}}},
    {"risk_and_signals": {"risk": 12, "signals": {"security": 12}}},
    {"securityScore": 98, "overallSecurityScore": 98},
    {"decision_v2": "BLOCK", "decision_authority": "hard_gate"},
])
def test_legacy_result_aliases_without_evidence_require_review(legacy):
    payload = {"extension_id": "synthetic-alias", **copy.deepcopy(legacy)}

    refresh_governance_decision(payload)

    assert payload["final_verdict"] == payload["decision_v2"] == "NEEDS_REVIEW"
    assert "overall_score" not in payload["scoring_v2"]
    assert "overall_security_score" not in payload
    assert payload["report_view_model"]["scorecard"]["score"] is None
    assert all(key not in payload for key in ("risk_and_signals", "securityScore", "overallSecurityScore"))


def test_nested_legacy_coverage_beats_a_conflicting_top_level_reason_list():
    bundle = _bundle(signals=[], declared_categories=[], overall=80, stale_final="ALLOW")
    bundle["scoring_v2"].update(
        coverage_cap_applied=True, coverage_cap_reason="SAST coverage missing"
    )
    payload = _payload(bundle)
    payload["scoring_v2"] = {"coverage_review_reasons": []}
    payload["report_view_model"] = {
        "scorecard": {"score": 80, "score_label": "LOW RISK", "one_liner": "Low risk overall"},
        "unified_summary": {"headline": "Appears safe"},
    }

    assert refresh_governance_decision(payload) is True
    assert "SAST coverage missing" in payload["final_reasons"]
    assert payload["governance_bundle"]["decision"]["replay_status"] == "incomplete"
    assert not needs_rescan(payload) and rescan_needed(payload)
    view = payload["report_view_model"]
    assert view["scorecard"]["score"] is None
    assert view["scorecard"]["score_label"] == "UNKNOWN"
    assert "Do not install yet" in view["unified_summary"]["headline"]


def test_refresh_prefers_valid_summary_bundle_over_incomplete_top_bundle():
    summary_bundle = _bundle(
        signals=[],
        declared_categories=[],
        overall=89,
        stale_final="BLOCK",
        decision_version=DECISION_VERSION,
    )
    summary_bundle["decision"]["final_authority"] = "hard_gate"
    summary_bundle["scoring_v2"]["gate_results"] = [
        {"gate_id": "CRITICAL_SAST", "triggered": True, "decision": "BLOCK", "confidence": 1, "reasons": ["Baseline evidence"]}
    ]
    top_bundle = _bundle(signals=[], declared_categories=[], overall=89, stale_final="ERROR")
    payload = {
        **_payload(top_bundle),
        "summary": {"governance_bundle": summary_bundle},
        "final_verdict": "ALLOW",
    }

    # Neither copy has its pack: the validated saved block gate keeps the block.
    assert refresh_governance_decision(payload) is False
    assert payload["governance_bundle"]["decision"]["replay_status"] == "incomplete"
    assert payload["final_verdict"] == "BLOCK"
    assert payload["final_authority"] == "hard_gate"
    assert not needs_rescan(payload) and rescan_needed(payload)


def test_local_refresh_leaves_unrebuildable_scoring_in_storage():
    from scripts.refresh_governance_decisions import _refresh_container

    bundle = _bundle(signals=[], declared_categories=[], overall=80, stale_final="ALLOW")
    payload = _payload(bundle)
    bundle["scoring_v2"].pop("coverage_cap_applied")
    payload["scoring_v2"] = {
        "coverage_cap_applied": True,
        "coverage_cap_reason": "SAST coverage missing",
    }

    before = copy.deepcopy(payload)
    assert _refresh_container(payload, "synthetic") is None
    assert payload == before
    refresh_governance_decision(payload)
    assert payload["final_verdict"] == "NEEDS_REVIEW"
    assert not needs_rescan(payload) and rescan_needed(payload)


def test_trusted_org_exception_applies_when_legacy_gate_evidence_is_unavailable():
    """Stored-report replay without the table: calls ``recompute_final_decision``."""
    extension_id = "synthetic-org-extension"
    bundle = _bundle(signals=[], declared_categories=[], overall=89, stale_final="BLOCK")
    bundle["decision"]["final_authority"] = "hard_gate"
    bundle["signal_pack"] = {"extension_id": extension_id}
    bundle["scoring_v2"].update(scoring_version="2.1.3", weights_version="v1")
    bundle["scoring_v2"].pop("gate_results")

    policy = OrgPolicy(allow_ids={extension_id})
    for identity in (None, "unrelated-extension"):
        assert (
            recompute_final_decision(bundle, org_policy=policy, extension_id=identity)[
                "final_verdict"
            ]
            == "NEEDS_REVIEW"
        )
    result = recompute_final_decision(bundle, org_policy=policy, extension_id=extension_id)

    assert result["final_verdict"] == "ALLOW"
    assert result["final_authority"] == "org_allow_exception"


def test_a_saved_low_confidence_is_not_read_by_a_replay_without_the_table():
    """Formerly the low-confidence rung. The saved confidence is not read."""
    bundle = _bundle(signals=[], declared_categories=[], overall=89, stale_final="NEEDS_REVIEW")
    bundle["scoring_v2"]["overall_confidence"] = 0.3
    bundle["decision"].update(final_authority="low_confidence", insufficient_data=True)

    decision = recompute_final_decision(bundle)
    assert decision["final_verdict"] == "NEEDS_REVIEW"
    assert decision["final_authority"] == "rescan_required"
    assert decision["insufficient_data"] is False
    assert decision["replay_status"] == "incomplete"


@pytest.mark.parametrize("critical", [False, True], ids=["no finding", "critical finding"])
def test_served_low_confidence_report_is_rescored_from_its_saved_pack(
    monkeypatch, critical
):
    """Served-path counterpart of the test above.

    The saved confidence is not an input when the saved pack is there: the pack is
    scored again. Low confidence has no table-mode verdict yet (ADR 0006 section 12),
    so only the shared rule is asserted: an established
    violation blocks whatever the confidence.
    """
    from tests.scoring.test_shadow_models import _pack

    row = _stored(monkeypatch, _pack(critical=critical))
    for scoring in (row["scoring_v2"], row["governance_bundle"]["scoring_v2"]):
        scoring["overall_confidence"] = 0.3
    row["governance_bundle"]["decision"].update(
        final_verdict="NEEDS_REVIEW", final_authority="low_confidence", insufficient_data=True
    )

    verdict, authority, replay_status = _served(row)

    assert replay_status is None
    if critical:
        assert verdict == "BLOCK"
        assert authority == "table_violation"


def test_served_low_confidence_report_without_its_pack_goes_to_review():
    """Served-path counterpart of the test above, for a report saved without its pack.

    Without the pack the served path cannot replay the decision, so it reviews in
    instead of trusting the saved confidence, and the report needs a rescan.
    """
    bundle = _bundle(signals=[], declared_categories=[], overall=89, stale_final="NEEDS_REVIEW")
    bundle["scoring_v2"]["overall_confidence"] = 0.3
    bundle["decision"].update(final_authority="low_confidence", insufficient_data=True)

    verdict, _, replay_status = _served(_payload(bundle))

    assert (verdict, replay_status) == ("NEEDS_REVIEW", "incomplete")


def _score_only_block_pack(*, critical=False, coverage="complete"):
    """Many code findings and obfuscated files: a security score under 30, no BLOCK gate."""
    from extension_shield.governance.signal_pack import EntropySignalPack
    from tests.scoring.utils import (
        add_network_analysis,
        add_permissions,
        make_min_signal_pack,
        make_sast_finding,
        set_code_coverage,
    )

    pack = make_min_signal_pack(extension_id="abcd" * 8)
    pack.sast.files_scanned = 40
    set_code_coverage(pack, state=coverage, unanalyzed=0 if coverage == "complete" else 3)
    pack.sast.deduped_findings = [
        make_sast_finding(check_id=f"error-{i}", file_path=f"e{i}.js", severity="ERROR")
        for i in range(11)
    ] + [
        make_sast_finding(check_id=f"warning-{i}", file_path=f"w{i}.js", severity="WARNING")
        for i in range(28)
    ]
    if critical:
        pack.sast.deduped_findings.append(
            make_sast_finding(check_id="eval", file_path="bg.js", severity="CRITICAL")
        )
    pack.entropy = EntropySignalPack(
        files_analyzed=40,
        obfuscated_count=20,
        suspicious_count=20,
        suspected_obfuscation_files=[f"o{i}.js" for i in range(20)],
        high_risk_patterns={"function_constructor": 18, "eval_usage": 3},
        overall_risk="high",
    )
    add_network_analysis(pack)
    add_permissions(
        pack,
        api_permissions=["cookies", "webRequest", "tabs", "storage", "history"],
        has_broad_host_access=True,
    )
    return pack


def test_a_score_only_block_is_decided_by_the_table_when_served(monkeypatch):
    """A score-only BLOCK: no gate blocks it, only the weighted score did
    (security score below 30 until the score was removed in 7.6).

    The table decides it, and the served path gives the verdict the scan wrote.
    """
    row = _stored(monkeypatch, _score_only_block_pack())
    scoring = row["governance_bundle"]["scoring_v2"]
    assert "security_score" not in scoring
    assert not [
        gate for gate in scoring["gate_results"]
        if gate.get("triggered") and gate.get("decision") == "BLOCK"
    ]
    written = row["governance_bundle"]["decision"]
    fresh = (written["final_verdict"], written["final_authority"])

    served = _served(row)

    assert served[2] is None
    assert fresh == served[:2]
    assert fresh[1].startswith("table_")


@pytest.mark.parametrize("coverage", ["complete", "partial"])
def test_an_established_violation_blocks_a_score_only_case(
    monkeypatch, coverage
):
    """The table is never looser than an established violation, and a coverage gap
    never hides one: the same low-score evidence plus a critical finding blocks on
    the fresh scan and on the served path.
    """
    pack = _score_only_block_pack(critical=True, coverage=coverage)
    row = _stored(monkeypatch, pack)
    written = row["governance_bundle"]["decision"]
    expected = ("BLOCK", "table_violation")

    assert (written["final_verdict"], written["final_authority"]) == expected
    assert _served(row)[:2] == expected


def test_successful_maintenance_replay_clears_old_incomplete_status():
    from scripts.refresh_governance_decisions import _refresh_container

    from datetime import datetime, timezone

    from extension_shield.scoring.coverage import evaluate_coverage
    from extension_shield.scoring.gates import HardGates
    from extension_shield.scoring.stored_block import scoring_block
    from tests.scoring.utils import add_network_analysis, make_min_signal_pack, set_code_coverage

    payload = _payload(_bundle(signals=[], declared_categories=[], overall=80, stale_final="NEEDS_REVIEW"))
    bundle = payload["governance_bundle"]
    pack = make_min_signal_pack(extension_id=payload["extension_id"])
    pack.created_at = datetime(2026, 12, 4, tzinfo=timezone.utc)
    pack.sast.files_scanned = 12
    add_network_analysis(pack)
    set_code_coverage(pack)
    payload["manifest"] = {"manifest_version": 3, "version": "1.0.0"}
    bundle["signal_pack"] = pack.model_dump(mode="json")
    bundle["decision"]["replay_status"] = "incomplete"
    bundle["scoring_v2"] = payload["scoring_v2"] = scoring_block(
        verdict="ALLOW",
        reasons=[],
        authority="table_pass",
        coverage=evaluate_coverage(pack),
        gate_results=HardGates().evaluate_all(pack, payload["manifest"]),
    )

    assert _refresh_container(payload, "synthetic") is not None
    assert bundle["decision"]["final_verdict"] == "ALLOW"
    assert bundle["decision"]["decision_version"] == DECISION_VERSION
    assert "replay_status" not in bundle["decision"]


def test_incomplete_public_projection_cannot_stamp_itself_on_replay():
    complete = _bundle(signals=[], declared_categories=[], overall=89, stale_final="ALLOW")
    incomplete = copy.deepcopy(complete)
    incomplete["scoring_v2"].pop("gate_results")
    payload = _payload(incomplete)
    payload["summary"] = {"governance_bundle": complete}

    for _ in range(3):
        refresh_governance_decision(payload)
        decision = payload["governance_bundle"]["decision"]
        assert decision["final_verdict"] == "NEEDS_REVIEW"
        assert decision["replay_status"] == "incomplete"
        assert "decision_version" not in decision


@pytest.mark.parametrize("reverse", [False, True])
def test_disputed_block_preserves_authority_and_reasons_after_repeated_replay(reverse):
    gate = _bundle(signals=[], declared_categories=[], overall=89)
    gate["scoring_v2"]["gate_results"] = [
        {"gate_id": "CRITICAL_SAST", "triggered": True, "decision": "BLOCK", "confidence": 1, "reasons": ["Synthetic gate"]}
    ]
    threshold = _bundle(signals=[], declared_categories=[], overall=20)
    top, summary = (gate, threshold) if reverse else (threshold, gate)
    payload = _payload(top)
    payload["summary"] = {"governance_bundle": summary}

    refresh_governance_decision(payload)
    first = copy.deepcopy(payload["governance_bundle"]["decision"])
    assert first["final_authority"] == "hard_gate"
    assert first["final_reasons"][0] == "Synthetic gate"
    assert first["replay_status"] == "incomplete"
    assert not needs_rescan(payload) and rescan_needed(payload)
    for _ in range(2):
        assert refresh_governance_decision(payload) is False
        assert payload["governance_bundle"]["decision"] == first
        assert payload["summary"]["governance_bundle"]["decision"] == first


@pytest.mark.parametrize("scoped", [False, True])
@pytest.mark.parametrize("reverse", [False, True])
def test_incomplete_legacy_block_does_not_depend_on_record_order(scoped, reverse):
    allow = {"decision": {"final_verdict": "ALLOW", "final_authority": "score_pass"}}
    block = {"decision": {"final_verdict": "BLOCK", "final_authority": "score_threshold"}}
    top, summary = (block, allow) if reverse else (allow, block)
    payload = {"governance_bundle": top, "summary": {"governance_bundle": summary}}
    if scoped:
        payload["organization_decision"] = {"final_verdict": "ALLOW", "final_reasons": ["private"]}

    refresh_governance_decision(payload)

    decision = payload["governance_bundle"]["decision"]
    assert decision["final_verdict"] == "NEEDS_REVIEW"
    assert decision["replay_status"] == "incomplete"
    assert "decision_version" not in decision


@pytest.mark.parametrize(
    ("authority", "expected"),
    [("hard_gate", "NEEDS_REVIEW"), ("org_block", "NEEDS_REVIEW")],
)
def test_scoped_legacy_fallback_only_keeps_affirmative_baseline_block(authority, expected):
    payload = {
        "final_verdict": "BLOCK",
        "final_authority": authority,
        "organization_decision": {"final_verdict": "BLOCK", "final_reasons": ["private"]},
    }

    refresh_governance_decision(payload)

    decision = payload["governance_bundle"]["decision"]
    assert decision["final_verdict"] == expected
    assert decision["replay_status"] == "incomplete"
    assert "decision_version" not in decision
    if expected == "BLOCK":
        assert decision["final_authority"] == "hard_gate"
