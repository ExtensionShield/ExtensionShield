"""Only a scan of a published store listing may use a model, and only to describe its decision."""

import json
from types import SimpleNamespace

import pytest

from extension_shield.core import narration, report_view_model
from extension_shield.core.analyzers.permissions import load_permission_notes
from extension_shield.core.impact_analyzer import ImpactAnalyzer
from extension_shield.core.layer_details_generator import GATE_SECTION
from extension_shield.core.layer_text import (
    CLAIM_TEXT,
    COVERAGES,
    DIMENSIONS,
    LEVELS,
    RULEPACK_TEXT,
)
from extension_shield.core.narration import (
    GATE_DECISIONS,
    HOST_ACCESS,
    STORE_SCAN,
    UPLOAD_SCAN,
    VERDICTS,
    decision_summary,
    model_calls,
    model_calls_allowed,
    narrate,
)
from extension_shield.core.prompt_helpers import classify_host_access_scope
from extension_shield.core.summary_generator import decision_context
from extension_shield.llm.clients.fallback import LLMFallbackError
from extension_shield.llm.clients.permit import ModelCallNotPermitted, require_permit

STORE_ID = "abcdefghijklmnopabcdefghijklmnop"
STORE_URL = f"https://chromewebstore.google.com/detail/sample/{STORE_ID}"
UPLOADED = "/srv/results/5f0c1c1e-upload.zip"


@pytest.mark.parametrize("path", [STORE_URL, STORE_ID])
def test_a_store_scan_may_use_a_model(path):
    assert model_calls_allowed({"scan_source": STORE_SCAN, "chrome_extension_path": path})


@pytest.mark.parametrize(
    "state",
    [
        {"scan_source": UPLOAD_SCAN, "chrome_extension_path": UPLOADED},
        # Either sign of an upload is enough to refuse.
        {"scan_source": UPLOAD_SCAN, "chrome_extension_path": STORE_URL},
        {"scan_source": STORE_SCAN, "chrome_extension_path": UPLOADED},
        # A scan that does not say where it came from is refused.
        {"chrome_extension_path": STORE_URL},
        {"scan_source": None, "chrome_extension_path": STORE_URL},
        {"scan_source": STORE_SCAN},
        {"scan_source": STORE_SCAN, "chrome_extension_path": None},
        {},
    ],
)
def test_anything_else_may_not(state):
    assert not model_calls_allowed(state)


def test_a_store_scan_gets_a_permit_for_the_block_only():
    with model_calls({"scan_source": STORE_SCAN, "chrome_extension_path": STORE_URL}) as allowed:
        assert allowed
        require_permit()
    with pytest.raises(ModelCallNotPermitted):
        require_permit()


def test_an_upload_gets_no_permit():
    with model_calls({"scan_source": UPLOAD_SCAN, "chrome_extension_path": UPLOADED}) as allowed:
        assert not allowed
        with pytest.raises(ModelCallNotPermitted):
            require_permit()


class _Probe:
    """Stands in for an analyzer and reports whether its thread may call a model."""

    def analyze(self, **_kwargs):
        try:
            require_permit()
        except ModelCallNotPermitted:
            return {"permitted": False}
        return {"permitted": True}


def _analyzer_permits(state):
    from extension_shield.core.extension_analyzer import ExtensionAnalyzer

    runner = ExtensionAnalyzer(extension_dir="unused", manifest={}, metadata=None)
    for name in vars(runner):
        if name.endswith("_analyzer"):
            setattr(runner, name, _Probe())
    with model_calls(state):
        return {result["permitted"] for result in runner.analyze().values()}


@pytest.mark.parametrize(
    "state",
    [
        {"scan_source": STORE_SCAN, "chrome_extension_path": STORE_URL},
        {"scan_source": UPLOAD_SCAN, "chrome_extension_path": UPLOADED},
    ],
)
def test_the_analyzers_never_hold_a_permit(state):
    """Analyzers run in their own threads, which get no permit even from a store scan's."""
    assert _analyzer_permits(state) == {False}


# --- what a model is told ---------------------------------------------------------

# Text that only the package, its listing or the scan's free-text output holds.
PACKAGE_TEXT = (
    "Quillmark",
    "quillmark",
    "QUILLMARK",
    "example",
    "https://",
    ".js",
    "1.4.2",
)
MANIFEST = {
    "manifest_version": 3,
    "name": "Quillmark Notes",
    "version": "1.4.2",
    "description": "Keeps notes. quillmark-description-marker",
    "permissions": [
        "tabs",
        "cookies",
        "tabs",
        "https://portal.quillmark.example/*",
        "quillmarkPermission",
        7,
    ],
    "host_permissions": ["https://portal.quillmark.example/*", "<all_urls>"],
    "background": {"service_worker": "quillmark_worker.js"},
}
ANALYSIS = {
    "permissions_analysis": {
        "permissions_details": {"cookies": {"justification_reasoning": "quillmark opinion"}}
    },
    "javascript_analysis": {
        "sast_findings": {
            "quillmark_worker.js": [
                {
                    "check_id": "QUILLMARK_RULE_7",
                    "path": "quillmark_worker.js",
                    "extra": {
                        "message": "posts to https://collector.quillmark.example/c",
                        "lines": "fetch('https://collector.quillmark.example/c')",
                    },
                }
            ]
        }
    },
}


def _bundle(verdict="NEEDS_REVIEW", authority="decision_table", **decision):
    return {
        "decision": {
            "final_verdict": verdict,
            "final_authority": authority,
            "final_reasons": ["quillmark_worker.js posts to collector.quillmark.example"],
            "deciding_row": "R4",
            "policy_version": "v0",
            "assessments": [
                {"dimension": "security", "level": "none", "coverage": "complete"},
                {"dimension": "privacy", "level": "concern", "coverage": "complete"},
                {"dimension": "governance", "level": "concern", "coverage": "partial"},
            ],
            **decision,
        },
        "decision_table": {
            "authoritative": True,
            "findings": [
                {
                    "claim": "network_send",
                    "dimension": "privacy",
                    "level": "concern",
                    "examples": ["quillmark_worker.js:4"],
                    "observations": 3,
                },
                {"claim": "sensitive_permission", "dimension": "privacy", "level": "note"},
                {
                    "claim": "rulepack.review:QUILLMARK_RULE_7",
                    "dimension": "governance",
                    "level": "concern",
                },
                {
                    "claim": "rulepack.review:QUILLMARK_RULE_8",
                    "dimension": "governance",
                    "level": "concern",
                },
                # A claim the scanner has no sentence for is not passed on.
                {"claim": "quillmark_claim", "dimension": "security", "level": "concern"},
            ],
        },
        "scoring_v2": {
            "overall_score": 41,
            "decision": verdict,
            "gate_results": [
                {
                    "gate_id": "SENSITIVE_EXFIL",
                    "decision": "WARN",
                    "triggered": True,
                    "confidence": 0.9,
                    "reasons": ["quillmark_worker.js sends cookies"],
                },
                {"gate_id": "QUILLMARK_GATE", "decision": "WARN", "triggered": True},
                {"gate_id": "CRITICAL_SAST", "decision": "quillmark decision", "triggered": True},
                {"gate_id": "TOS_VIOLATION", "decision": "BLOCK", "triggered": False},
            ],
        },
    }


def _summary(bundle=None, verdict=None):
    return decision_summary(decision_context(bundle or _bundle(), verdict), MANIFEST, ANALYSIS)


def _leaves(value):
    """Every key and value in ``value``; fails on anything that is not text."""
    if isinstance(value, dict):
        for key, child in value.items():
            yield key
            yield from _leaves(child)
    elif isinstance(value, list):
        for child in value:
            yield from _leaves(child)
    else:
        assert isinstance(value, str), f"not text: {value!r}"
        yield value


def test_the_summary_says_what_was_decided():
    summary = _summary()

    assert summary["verdict"] == "NEEDS_REVIEW"
    assert summary["sections"] == {
        "security": {"level": "none", "coverage": "complete", "findings": []},
        "privacy": {
            "level": "concern",
            "coverage": "complete",
            "findings": [
                {
                    "claim": "network_send",
                    "level": "concern",
                    "text": "Has code that could send data to outside servers.",
                },
                {
                    "claim": "sensitive_permission",
                    "level": "note",
                    "text": "Requests a permission that reaches sensitive data.",
                },
            ],
        },
        "governance": {
            "level": "concern",
            "coverage": "partial",
            # Two rules of one class are one finding, without the rules' ids.
            "findings": [
                {
                    "claim": "rulepack.review",
                    "level": "concern",
                    "text": "Matches a policy rule that needs review.",
                }
            ],
        },
    }
    assert summary["gates_triggered"] == [{"gate_id": "SENSITIVE_EXFIL", "decision": "WARN"}]
    assert summary["permissions"] == ["tabs", "cookies"]
    assert summary["host_access"] == "ALL_WEBSITES"
    assert {"can_read_cookies", "can_read_tabs", "can_read_all_sites"} <= set(
        summary["capabilities"]
    )


def test_every_word_a_model_is_told_comes_from_a_list_the_scanner_owns():
    capability_names = set(
        ImpactAnalyzer().capability_flags({}, {}, classify_host_access_scope({}))
    )
    field_names = {
        "verdict", "sections", "gates_triggered", "permissions", "host_access", "capabilities",
        "level", "coverage", "findings", "claim", "text", "gate_id", "decision",
    }  # fmt: skip
    allowed = (
        field_names
        | set(DIMENSIONS)
        | set(VERDICTS)
        | set(LEVELS)
        | set(COVERAGES)
        | set(CLAIM_TEXT)
        | set(CLAIM_TEXT.values())
        | {f"rulepack.{rule_class}" for rule_class in RULEPACK_TEXT}
        | set(RULEPACK_TEXT.values())
        | set(GATE_SECTION)
        | set(GATE_DECISIONS)
        | set(load_permission_notes())
        | set(HOST_ACCESS)
        | capability_names
    )

    for verdict in VERDICTS:
        told = set(_leaves(_summary(_bundle(verdict=verdict))))
        assert told <= allowed, sorted(told - allowed)


def test_nothing_the_package_wrote_is_in_the_summary():
    text = json.dumps(_summary())
    for marker in PACKAGE_TEXT:
        assert marker not in text
    # No score, count or confidence either.
    assert not any(character.isdigit() for character in text)


@pytest.mark.parametrize(
    "bundle",
    [
        None,
        {},
        _bundle(verdict="ERROR"),
        # An organization's own decision: its findings may disagree with it.
        _bundle(verdict="ALLOW", authority="org_allow_exception"),
        # A report replayed without its assessments: the table did not decide it.
        _bundle(replay_status="incomplete"),
        _bundle(assessments=[{"dimension": "security", "level": "none", "coverage": "complete"}]),
    ],
)
def test_no_summary_unless_the_table_decided(bundle):
    assert decision_summary(decision_context(bundle), MANIFEST, ANALYSIS) is None


def test_no_summary_for_a_verdict_the_table_did_not_reach():
    # The served verdict differs from the table's: there is nothing of its to explain.
    assert _summary(_bundle(verdict="BLOCK"), verdict="NEEDS_REVIEW") is None


# --- asking ------------------------------------------------------------------------

GOOD_SUMMARY = {
    "one_liner": "Needs review: it could send data to outside servers.",
    "why_this_score": [
        "It has code that could send data to outside servers.",
        "It requests a permission that reaches sensitive data.",
        "It matches a policy rule that needs review.",
    ],
    "what_to_watch": ["Runs on all websites; check what it does on sensitive accounts."],
}
GOOD_SECTIONS = {
    "security": {
        "one_liner": "No security findings in the checks performed.",
        "key_points": [],
        "what_to_watch": [],
    },
    "privacy": {
        "one_liner": "Needs review: it could send data to outside servers.",
        "key_points": ["It has code that could send data to outside servers."],
        "what_to_watch": ["Check where it could send data before installing."],
    },
    "governance": {
        "one_liner": "Needs review: it matches a policy rule; some checks could not be completed.",
        "key_points": ["It matches a policy rule that needs review."],
        "what_to_watch": ["Review the policy finding before you install it."],
    },
}
SUMMARY_PROMPT = "Decision summary (source of truth)"


def _state(**changes):
    return {
        "scan_source": STORE_SCAN,
        "chrome_extension_path": STORE_URL,
        "governance_bundle": _bundle(),
        "governance_verdict": "NEEDS_REVIEW",
        "manifest_data": MANIFEST,
        "analysis_results": ANALYSIS,
        "extension_metadata": {"title": "Quillmark Notes", "description": "quillmark listing"},
        **changes,
    }


@pytest.fixture
def model(monkeypatch):
    """Stands in for the model client. ``model.answer(prompt)`` gives the reply or raises."""

    def good(prompt):
        return json.dumps(GOOD_SUMMARY if SUMMARY_PROMPT in prompt else GOOD_SECTIONS)

    stand_in = SimpleNamespace(prompts=[], answer=good)

    def invoke(messages, **_settings):
        require_permit()  # as the real client does
        prompt = "\n".join(message.content for message in messages)
        stand_in.prompts.append(prompt)
        return SimpleNamespace(content=stand_in.answer(prompt))

    monkeypatch.setattr(narration, "invoke_with_fallback", invoke)
    return stand_in


def test_a_store_scan_is_narrated_from_its_decision(model):
    told = narrate(_state())

    assert told == {
        "verdict": "NEEDS_REVIEW",
        "executive_summary": {
            **GOOD_SUMMARY,
            "summary": GOOD_SUMMARY["one_liner"],
            "key_findings": GOOD_SUMMARY["why_this_score"],
            "recommendations": GOOD_SUMMARY["what_to_watch"],
        },
        "layer_details": GOOD_SECTIONS,
    }
    assert len(model.prompts) == 2
    assert sum(SUMMARY_PROMPT in prompt for prompt in model.prompts) == 1
    # The permit ended with the call.
    with pytest.raises(ModelCallNotPermitted):
        require_permit()


def test_the_prompts_hold_nothing_the_package_wrote(model):
    narrate(_state())

    for prompt in model.prompts:
        # Each is told the finding in the scanner's own sentence.
        assert "Has code that could send data to outside servers." in prompt
        for marker in ("Quillmark", "quillmark", "QUILLMARK", "collector.", "portal.", "1.4.2"):
            assert marker not in prompt


@pytest.mark.parametrize(
    "changes",
    [
        {"scan_source": UPLOAD_SCAN, "chrome_extension_path": UPLOADED},
        {"scan_source": UPLOAD_SCAN},
        {"chrome_extension_path": UPLOADED},
        {"scan_source": None},
    ],
)
def test_an_upload_is_never_narrated(model, changes):
    assert narrate(_state(**changes)) == {
        "verdict": None,
        "executive_summary": None,
        "layer_details": None,
    }
    assert model.prompts == []


@pytest.mark.parametrize(
    "changes",
    [
        {"governance_bundle": None, "governance_verdict": "ERROR"},
        {"governance_bundle": _bundle(verdict="ERROR"), "governance_verdict": "ERROR"},
        {
            "governance_bundle": _bundle(verdict="ALLOW", authority="org_allow_exception"),
            "governance_verdict": "ALLOW",
        },
        {"governance_bundle": _bundle(replay_status="incomplete")},
    ],
)
def test_no_decision_no_model_request(model, changes):
    told = narrate(_state(**changes))

    assert told["executive_summary"] is None and told["layer_details"] is None
    assert model.prompts == []


@pytest.mark.parametrize("failing, kept", [(True, "layer_details"), (False, "executive_summary")])
def test_one_text_failing_does_not_lose_the_other(model, failing, kept):
    good = model.answer

    def answer(prompt):
        if (SUMMARY_PROMPT in prompt) is failing:
            raise RuntimeError("provider error")
        return good(prompt)

    model.answer = answer
    told = narrate(_state())

    assert told["verdict"] == "NEEDS_REVIEW"
    assert told[kept]
    assert [name for name in narration.TEXTS if told[name] is None] == [
        "executive_summary" if failing else "layer_details"
    ]


def test_no_provider_leaves_the_report_its_own_text(model):
    def unavailable(_prompt):
        raise LLMFallbackError("no provider answered")

    model.answer = unavailable

    assert narrate(_state()) == {
        "verdict": "NEEDS_REVIEW",
        "executive_summary": None,
        "layer_details": None,
    }


@pytest.mark.parametrize(
    "reply",
    [
        # Argues with the verdict.
        {
            "one_liner": "This extension is safe to install.",
            "why_this_score": ["No concerns were found.", "It is low risk.", "It looks safe."],
            "what_to_watch": ["Runs on all websites."],
            "security": {"one_liner": "Looks safe.", "key_points": [], "what_to_watch": []},
            "privacy": {"one_liner": "Low risk.", "key_points": [], "what_to_watch": []},
            "governance": {"one_liner": "No concerns.", "key_points": [], "what_to_watch": []},
        },
        # States a score.
        {
            "one_liner": "Needs review: it scored 41/100.",
            "why_this_score": ["Its score is 41.", "b", "c"],
            "what_to_watch": ["Runs on all websites."],
            "security": {"one_liner": "Rated 9/10.", "key_points": [], "what_to_watch": []},
            "privacy": {"one_liner": "Needs review.", "key_points": [], "what_to_watch": []},
            "governance": {"one_liner": "Needs review.", "key_points": [], "what_to_watch": []},
        },
        # Not the shape asked for.
        ["BLOCK"],
        {"verdict": "BLOCK", "findings": [{"claim": "malicious_behavior_confirmed"}]},
    ],
)
def test_a_reply_the_checks_refuse_is_dropped(model, reply):
    model.answer = lambda _prompt: json.dumps(reply)

    told = narrate(_state())

    assert told == {"verdict": "NEEDS_REVIEW", "executive_summary": None, "layer_details": None}
    assert len(model.prompts) == 2


def test_the_report_shows_the_texts_narration_names():
    assert report_view_model.NARRATED_TEXTS == narration.TEXTS
