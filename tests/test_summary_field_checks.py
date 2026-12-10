"""Every user-visible AI summary field is checked against the served verdict.

Generated text that contradicts the verdict, or that states a score, is not
shown: the deterministic text is. Regressions for the independent review of
the verdict-led report text (each example below was shown before the fix).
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
        "headline": "No issues that need review were found in the checks performed.",
        "narrative": "It can store data locally and runs only on the sites it lists.",
        "tldr": "No issues that need review were found.",
        "concerns": ["It can store data locally."],
        "recommendation": "Keep it updated and watch for new permissions.",
    },
    "NEEDS_REVIEW": {
        "headline": "Needs review: check these findings before installing.",
        "narrative": "It can read site cookies and send data to other servers.",
        "tldr": "Check the findings below before installing.",
        "concerns": ["It can read site cookies."],
        "recommendation": "Review the findings before you install it.",
    },
    "BLOCK": {
        "headline": "Do not install: major concerns were found.",
        "narrative": "Its code captures keystrokes and sends them to another server.",
        "tldr": "Do not install it.",
        "concerns": ["Captures keystrokes and transmits them externally."],
        "recommendation": "Do not install it without a manual security review.",
    },
}
# The reviewer's example plus a contradiction placed in each other field.
CONTRADICTIONS = {
    "ALLOW": [
        ("headline", "Dangerous: this extension was blocked, do not install."),
        ("recommendation", "Do not install this extension."),
        ("concerns", ["This extension is malicious."]),
        ("tldr", "Not safe to use."),
        ("narrative", "It was blocked by the store."),
    ],
    "NEEDS_REVIEW": [
        ("recommendation", "It is safe to install."),
        ("concerns", ["No concerns were found."]),
    ],
    "BLOCK": [
        ("recommendation", "It looks safe; install it."),
        ("concerns", ["Nothing to worry about."]),
        ("narrative", "This is a low risk extension."),
    ],
}
SCORES = ["It scored 92/100.", "Its score is 40.", "Rated 8 out of 10.", "A 65 / 100 rating."]


def _unified(reply, verdict, monkeypatch):
    import extension_shield.llm.clients.fallback as fallback

    monkeypatch.setattr(
        fallback, "invoke_with_fallback", lambda *a, **k: Mock(content=json.dumps(reply))
    )
    return rvm.build_unified_consumer_summary(
        report_view_model={
            "scorecard": {"score": 92, "score_label": "LOW RISK"},
            "evidence": {"host_access_summary": {}, "capability_flags": {}},
            "layer_details": {},
            "highlights": {},
            "meta": {"name": "Synthetic"},
        },
        scoring_v2={"decision": verdict},
    )


@pytest.mark.parametrize("verdict", sorted(GOOD))
def test_a_reply_that_agrees_is_shown(verdict, monkeypatch):
    out = _unified(GOOD[verdict], verdict, monkeypatch)
    assert out["source"] == "llm"
    assert out["recommendation"] == GOOD[verdict]["recommendation"]


@pytest.mark.parametrize(
    ("verdict", "field", "text"),
    [(v, f, t) for v, cases in CONTRADICTIONS.items() for f, t in cases],
)
def test_a_contradiction_in_any_field_falls_back(verdict, field, text, monkeypatch):
    reply = {**GOOD[verdict], field: text}
    out = _unified(reply, verdict, monkeypatch)
    assert out["source"] == "fallback"
    assert json.dumps(text) not in json.dumps(out)


@pytest.mark.parametrize("verdict", sorted(GOOD))
@pytest.mark.parametrize("field", ["headline", "narrative", "tldr", "concerns", "recommendation"])
@pytest.mark.parametrize("text", SCORES)
def test_an_invented_score_in_any_field_falls_back(verdict, field, text, monkeypatch):
    reply = {**GOOD[verdict], field: [text] if field == "concerns" else text}
    out = _unified(reply, verdict, monkeypatch)
    assert out["source"] == "fallback"
    assert not score_text(json.dumps({k: v for k, v in out.items() if k != "source"}))


def test_the_fallback_states_no_score_and_agrees_with_the_verdict(monkeypatch):
    for verdict in GOOD:
        out = _unified({**GOOD[verdict], "tldr": "It scored 92/100."}, verdict, monkeypatch)
        fields = {k: out[k] for k in ("headline", "narrative", "tldr", "concerns", "recommendation")}
        assert summary_text_problems(fields, verdict) == []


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
def test_a_saved_executive_summary_with_a_bad_field_is_replaced(field, value, monkeypatch):
    saved = {
        "one_liner": "No issues that need review were found.",
        "why_this_score": ["It can store data locally."],
        "key_findings": ["It can store data locally."],
        "what_to_watch": ["Watch for new permissions."],
        field: value,
    }
    report = rvm.build_report_view_model(
        manifest={"name": "Synthetic", "version": "1.0.0", "manifest_version": 3},
        analysis_results={"executive_summary": saved},
        metadata={},
        extension_id="abcdefghijklmnopabcdefghijklmnop",
        scan_id="s",
        skip_llm=True,
        governance_verdict="ALLOW",
        governance_authority="table_pass",
    )
    shown = json.dumps(report["scorecard"]) + json.dumps(report["highlights"])
    assert json.dumps(value)[1:-1] not in shown
    # The deprecated score fields stay.
    assert isinstance(report["scorecard"]["score"], int)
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
    {"gate_id": "CRITICAL_SAST", "decision": "WARN", "reasons": ["eval() usage detected in content script"]},
    {"gate_id": "SENSITIVE_EXFIL", "decision": "WARN", "reasons": ["Extension has network permissions and cookie access"]},
]
MANIFEST = {
    "name": "Test Extension",
    "version": "1.0.0",
    "permissions": ["cookies", "activeTab", "webRequest"],
    "host_permissions": ["https://*/*"],
}


def _sections(reply):
    from unittest.mock import patch

    from extension_shield.core.layer_details_generator import LayerDetailsGenerator

    with patch(
        "extension_shield.core.layer_details_generator.invoke_with_fallback",
        lambda *a, **k: Mock(content=json.dumps(reply)),
    ):
        return LayerDetailsGenerator().generate(
            analysis_results={"permissions_analysis": {"permissions": MANIFEST["permissions"]}},
            manifest=MANIFEST,
            sections=SECTIONS,
            gates=GATES,
        )


def test_ai_section_text_that_states_a_score_is_not_shown():
    reply = json.loads(json.dumps(section_tests.GOOD_LAYERS))
    assert _sections(reply) is not None
    reply["security"]["key_points"][0] = "CRITICAL_SAST: eval() in content.js; security score 40/100."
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
        skip_llm=True,
        decision_payload=payload,
    )
    layers = report["layer_details"]
    for layer in layers.values():
        assert layer["one_liner"] == "Assessment unavailable. Rescan needed."
    if gates:
        assert "Captures keystrokes and transmits them externally" in layers["governance"]["key_points"]
    assert "It can read site cookies." in layers["privacy"]["key_points"]
    # Saved verdict reasons and the deprecated fields are untouched.
    assert payload["final_reasons"] == ["Saved reason one", "Saved reason two"]
    assert isinstance(report["scorecard"]["score"], int)
