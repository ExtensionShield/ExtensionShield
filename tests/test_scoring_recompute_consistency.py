"""Regression tests: GET-time recompute must not degrade or diverge from the
authoritative governance-bundle scoring.

Root cause guarded here: the top-level scoring_v2 was stamped with a stale "v2"
literal (!= ScoringEngine.VERSION "2.0.0"), which forced upgrade_legacy_payload
to recompute; the recompute read top-level virustotal_analysis/sast_results,
which are empty on hydrated rows (real output lives under summary /
governance_bundle), producing a false "insufficient data / 65".

Since phase 7.6 no score is computed: the saved rows below are older reports, and
the replay must still send them to review without reading their scores.
"""

import copy

from extension_shield.api.payload_helpers import upgrade_legacy_payload
from extension_shield.scoring.stored_block import SCORING_VERSION


def _authoritative_gb_scoring():
    return {
        "overall_score": 80,
        "security_score": 91,
        "privacy_score": 78,
        "governance_score": 100,
        "decision": "NEEDS_REVIEW",
        "risk_level": "low",
        "reasons": ["SAST coverage missing; score capped at 80"],
        "coverage_cap_applied": True,
        "coverage_cap_reason": "SAST coverage missing; score capped at 80",
        "scoring_version": SCORING_VERSION,
        "hard_gates_triggered": [],
        "security_layer": {"score": 91, "risk_level": "low", "factors": []},
        "privacy_layer": {"score": 78, "risk_level": "low", "factors": []},
        "governance_layer": {"score": 100, "risk_level": "none", "factors": []},
        "gate_results": [],
    }


def _row_with_stale_top_and_good_gb():
    """A row as served: stale top-level scoring_v2 ('v2', would recompute) but a
    current-version governance_bundle.scoring_v2, and VT only under summary."""
    vt = {
        "enabled": True,
        "summary": {"threat_level": "clean"},
        "files_analyzed": 5,
        "total_malicious": 0,
        "total_suspicious": 0,
        "file_results": [
            {
                "file_name": "bg.js",
                "virustotal": {
                    "found": True,
                    "detection_stats": {"malicious": 0, "suspicious": 0, "total_engines": 75, "undetected": 75},
                },
            }
        ],
    }
    return {
        "extension_id": "recomputeconsistencytestrowxxxxx",
        "report_view_model": {"scorecard": {}},
        "manifest": {"version": "1.0", "manifest_version": 3, "permissions": ["storage"]},
        "metadata": {"version": "1.0", "user_count": 90000},
        "sast_results": {},                 # top-level empty (real: SAST didn't run)
        "virustotal_analysis": {},          # top-level empty (real data is under summary)
        "summary": {"virustotal_analysis": vt},
        "scoring_v2": {
            "overall_score": 80, "decision": "NEEDS_REVIEW",
            "insufficient_data": False, "decision_authority": "score_threshold",
            "scoring_version": "v2",        # stale literal -> historically forced recompute
        },
        "governance_bundle": {"scoring_v2": _authoritative_gb_scoring()},
    }


def test_stale_version_and_missing_inputs_produce_review_without_a_score():
    up = upgrade_legacy_payload(copy.deepcopy(_row_with_stale_top_and_good_gb()), "x")
    sv = up["scoring_v2"]
    assert "overall_score" not in sv
    assert sv["decision"] == "NEEDS_REVIEW"
    assert sv.get("insufficient_data") is not True
    assert "scoring_version" not in sv
    assert up["governance_bundle"]["decision"]["replay_status"] == "incomplete"
    assert "security_layer" not in sv
    # No verdict comes from the saved copies; the report needs a rescan.
    assert sv.get("decision_authority") == "rescan_required"


def test_replay_projects_the_same_unavailable_score_in_both_copies():
    row = _row_with_stale_top_and_good_gb()
    gb = row["governance_bundle"]["scoring_v2"]
    up = upgrade_legacy_payload(copy.deepcopy(row), "x")
    sv = up["scoring_v2"]
    assert "overall_score" not in sv
    assert "overall_score" not in up["governance_bundle"]["scoring_v2"]
    assert sv["decision"] == gb["decision"] == "NEEDS_REVIEW"
    assert gb["coverage_cap_reason"] in sv["coverage_review_reasons"]


def test_missing_sast_never_reads_as_clean_after_recompute():
    """A saved blended score cannot attest to independent coverage."""
    row = _row_with_stale_top_and_good_gb()
    row.pop("governance_bundle")           # force a genuine recompute path
    row["scoring_v2"] = {"scoring_version": "v2", "overall_score": 80}
    up = upgrade_legacy_payload(copy.deepcopy(row), "x")
    sv = up["scoring_v2"]
    assert "virustotal_analysis" not in up["summary"]
    assert up["governance_bundle"]["decision"]["replay_status"] == "incomplete"
    assert sv.get("insufficient_data") is not True
    assert "overall_score" not in sv
    # SAST genuinely did not run -> coverage cap / review, never a clean high ALLOW.
    assert sv["decision"] != "ALLOW"
