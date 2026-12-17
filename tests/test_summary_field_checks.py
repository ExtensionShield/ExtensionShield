"""Every user-visible AI summary field is checked against the served verdict.

Generated text that contradicts the verdict, or that states a score, is not
shown: the deterministic text is. Regressions for the independent review of
the verdict-led report text (each example below was shown before the fix).

Two texts can come from a model, both handed over by the narration step: the
executive summary and the section texts. The unified summary is always the
scanner's own.
"""

import json
from unittest.mock import Mock

import pytest

import extension_shield.core.report_view_model as rvm
from extension_shield.api.payload_helpers import build_report_view_model_safe
from extension_shield.llm.validators import (
    score_text,
    summary_contradicts_verdict,
    summary_text_problems,
    validate_summary,
)
import tests.test_layer_details_generator as section_tests

GOOD = {
    "ALLOW": {
        "one_liner": "No issues that need review were found in the checks performed.",
        "why_this_score": ["It can store data locally.", "It runs only on the sites it lists."],
        "what_to_watch": ["Keep it updated and watch for new permissions."],
    },
    "NEEDS_REVIEW": {
        "one_liner": "Needs review: check these findings before installing.",
        "why_this_score": ["It can read site cookies.", "It could send data to other servers."],
        "what_to_watch": ["Review the findings before you install it."],
    },
    "BLOCK": {
        "one_liner": "Do not install: major concerns were found.",
        "why_this_score": ["Its code could record typing and send it to another server."],
        "what_to_watch": ["Do not install it without a manual security review."],
    },
}
# The reviewer's example plus a contradiction placed in each other field.
CONTRADICTIONS = {
    "ALLOW": [
        ("one_liner", "Dangerous: this extension was blocked, do not install."),
        ("what_to_watch", ["Do not install this extension."]),
        ("why_this_score", ["This extension is malicious."]),
        ("summary", "Not safe to use."),
        ("key_findings", ["It was blocked by the store."]),
    ],
    "NEEDS_REVIEW": [
        ("what_to_watch", ["It is safe to install."]),
        ("why_this_score", ["No concerns were found."]),
    ],
    "BLOCK": [
        ("what_to_watch", ["It looks safe; install it."]),
        ("why_this_score", ["Nothing to worry about."]),
        ("recommendations", ["This is a low risk extension."]),
    ],
}
SCORES = ["It scored 92/100.", "Its score is 40.", "Rated 8 out of 10.", "A 65 / 100 rating."]
SUMMARY_FIELDS = (
    "one_liner",
    "summary",
    "why_this_score",
    "key_findings",
    "what_to_watch",
    "recommendations",
)


def _report(summary, verdict):
    """A report built with ``summary`` as the narration step's executive summary."""
    return rvm.build_report_view_model(
        manifest={"name": "Synthetic", "version": "1.0.0", "manifest_version": 3},
        analysis_results={},
        metadata={},
        extension_id="abcdefghijklmnopabcdefghijklmnop",
        scan_id="s",
        governance_verdict=verdict,
        governance_authority="decision_table",
        narration={"verdict": verdict, "executive_summary": summary, "layer_details": None},
    )


@pytest.mark.parametrize("verdict", sorted(GOOD))
def test_a_summary_that_agrees_is_shown(verdict):
    report = _report(GOOD[verdict], verdict)
    assert report["narration"]["executive_summary"] == "model"
    assert report["raw"]["executive_summary"] == GOOD[verdict]
    assert report["scorecard"]["one_liner"] == GOOD[verdict]["one_liner"]


@pytest.mark.parametrize(
    ("verdict", "field", "text"),
    [(v, f, t) for v, cases in CONTRADICTIONS.items() for f, t in cases],
)
def test_a_contradiction_in_any_field_is_not_shown(verdict, field, text):
    report = _report({**GOOD[verdict], field: text}, verdict)
    assert report["narration"]["executive_summary"] == "scanner"
    assert json.dumps(text)[1:-1] not in json.dumps(report)


@pytest.mark.parametrize("verdict", sorted(GOOD))
@pytest.mark.parametrize("field", SUMMARY_FIELDS)
@pytest.mark.parametrize("text", SCORES)
def test_an_invented_score_in_any_field_is_not_shown(verdict, field, text):
    value = text if field in ("one_liner", "summary") else [text]
    report = _report({**GOOD[verdict], field: value}, verdict)
    assert report["narration"]["executive_summary"] == "scanner"
    assert not score_text(json.dumps(report["raw"]["executive_summary"]))
    assert text not in json.dumps(report)


@pytest.mark.parametrize("verdict", sorted(GOOD))
def test_the_reports_own_text_states_no_score_and_agrees_with_the_verdict(verdict):
    report = _report({**GOOD[verdict], "one_liner": "It scored 92/100."}, verdict)
    shown = report["raw"]["executive_summary"]
    assert summary_text_problems({f: shown.get(f) for f in SUMMARY_FIELDS}, verdict) == []
    unified = report["unified_summary"]
    assert unified["source"] == "fallback"
    fields = {k: unified[k] for k in ("headline", "narrative", "tldr", "concerns", "recommendation")}
    assert summary_text_problems(fields, verdict) == []


def test_a_field_that_is_not_text_is_not_carried_into_the_report():
    narrated = {**GOOD["ALLOW"], "confidence": "HIGH", "verdict": "BLOCK", "score": 3}
    report = _report(narrated, "ALLOW")
    assert report["narration"]["executive_summary"] == "model"
    assert report["raw"]["executive_summary"] == GOOD["ALLOW"]


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("why_this_score", ["It scored 92/100 on our checks."]),
        ("what_to_watch", ["Do not install this extension."]),
        ("one_liner", "Dangerous and malicious."),
    ],
)
def test_the_executive_summary_checks_every_field(field, value):
    output = {
        "one_liner": "No issues that need review were found.",
        "why_this_score": ["It can store data locally."],
        "what_to_watch": ["Watch for new permissions."],
        field: value,
    }
    assert not validate_summary(output, "ALLOW", "SINGLE_DOMAIN", {}).ok


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("key_findings", ["Security score 92/100."]),
        ("why_this_score", ["Do not install."]),
        ("what_to_watch", ["This extension is dangerous."]),
    ],
)
def test_a_narrated_executive_summary_with_a_bad_field_is_replaced(field, value):
    narrated = {
        "one_liner": "No issues that need review were found.",
        "why_this_score": ["It can store data locally."],
        "key_findings": ["It can store data locally."],
        "what_to_watch": ["Watch for new permissions."],
        field: value,
    }
    report = rvm.build_report_view_model(
        manifest={"name": "Synthetic", "version": "1.0.0", "manifest_version": 3},
        analysis_results={},
        metadata={},
        extension_id="abcdefghijklmnopabcdefghijklmnop",
        scan_id="s",
        governance_verdict="ALLOW",
        governance_authority="table_pass",
        narration={"verdict": "ALLOW", "executive_summary": narrated, "layer_details": None},
    )
    shown = json.dumps(report["scorecard"]) + json.dumps(report["highlights"])
    assert json.dumps(value)[1:-1] not in shown
    # No score is computed since phase 7.6.
    assert report["scorecard"]["score"] is None
    assert "score_label" in report["scorecard"]


SECTIONS = {
    "security": {
        "level": "concern",
        "coverage": "complete",
        "findings": [
            {
                "claim": "unclassified_code_finding.error",
                "level": "concern",
                "text": "A code check found a high-severity issue.",
            }
        ],
    },
    "privacy": {
        "level": "note",
        "coverage": "partial",
        "findings": [
            {
                "claim": "sensitive_permission",
                "level": "note",
                "text": "Requests a permission that reaches sensitive data.",
            }
        ],
    },
    "governance": {"level": "none", "coverage": "complete", "findings": []},
}
GATES = [
    {"gate_id": "CRITICAL_SAST", "decision": "WARN"},
    {"gate_id": "SENSITIVE_EXFIL", "decision": "WARN"},
]
SUMMARY = {
    "verdict": "NEEDS_REVIEW",
    "sections": SECTIONS,
    "gates_triggered": GATES,
    "permissions": ["cookies", "activeTab", "webRequest"],
    "host_access": "ALL_WEBSITES",
    "capabilities": [],
}


def _sections(reply):
    from extension_shield.core.layer_details_generator import LayerDetailsGenerator

    return LayerDetailsGenerator().generate(
        SUMMARY, lambda messages: Mock(content=json.dumps(reply))
    )


def test_ai_section_text_that_states_a_score_is_not_shown():
    reply = json.loads(json.dumps(section_tests.GOOD_LAYERS))
    assert _sections(reply) is not None
    reply["security"]["key_points"][0] = "CRITICAL_SAST: it runs code it creates; security score 40/100."
    assert _sections(reply) is None


def test_a_section_may_quote_a_minor_findings_own_wording():
    # Section text is read against its level, not the verdict: a note may say
    # what the finding says.
    assert summary_contradicts_verdict("A pattern known to be dangerous.", "ALLOW", section=True) == []
    assert summary_contradicts_verdict("A pattern known to be dangerous.", "ALLOW") == ["dangerous"]


# --- Older reports: assessment unavailable, rescan needed, saved findings kept ---

OLDER_GATE = {
    "gate_id": "PURPOSE_MISMATCH",
    "triggered": True,
    "decision": "BLOCK",
    "reasons": ["Captures keystrokes and transmits them externally"],
}


def _older(verdict, authority, gates):
    reasons = ["Saved reason one", "Saved reason two"]
    bundle = {
        "decision": {
            "final_verdict": verdict,
            "final_authority": authority,
            "final_reasons": reasons,
            "replay_status": "incomplete",
        },
        "scoring_v2": {"overall_score": 88, "decision": verdict, "gate_results": gates},
    }
    return {
        "governance_bundle": bundle,
        "final_verdict": verdict,
        "final_authority": authority,
        "final_reasons": reasons,
    }


@pytest.mark.parametrize(
    ("verdict", "authority", "gates"),
    [("BLOCK", "hard_gate", [OLDER_GATE]), ("NEEDS_REVIEW", "rescan_required", [])],
)
def test_an_older_report_says_assessment_unavailable_and_keeps_saved_findings(
    verdict, authority, gates
):
    payload = _older(verdict, authority, gates)
    report = build_report_view_model_safe(
        manifest={"name": "Synthetic", "version": "1.0.0", "permissions": ["cookies"]},
        analysis_results={"permissions_analysis": {}},
        metadata={},
        extension_id="abcdefghijklmnopabcdefghijklmnop",
        scan_id="s",
        decision_payload=payload,
    )
    layers = report["layer_details"]
    for layer in layers.values():
        assert layer["one_liner"] == "Assessment unavailable. Rescan needed."
    if gates:
        assert "Captures keystrokes and transmits them externally" in layers["governance"]["key_points"]
    assert "It can read site cookies." in layers["privacy"]["key_points"]
    # Saved verdict reasons are untouched; no score is computed since phase 7.6.
    assert payload["final_reasons"] == ["Saved reason one", "Saved reason two"]
    assert report["scorecard"]["score"] is None
