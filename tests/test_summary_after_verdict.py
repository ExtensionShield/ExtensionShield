"""The executive summary is written after the verdict, from the verdict, never the score."""

import json
from types import SimpleNamespace
from unittest.mock import Mock, patch

import pytest

from extension_shield.core import narration
from extension_shield.core.layer_details_generator import LayerDetailsGenerator
from extension_shield.core.narration import decision_summary
from extension_shield.core.report_view_model import _fallback_executive_summary
from extension_shield.core.summary_generator import (
    SummaryGenerator,
    decision_context,
)
from extension_shield.workflow import nodes
from extension_shield.workflow.node_types import CLEANUP_NODE

STORE = "https://chromewebstore.google.com/detail/_/abcdefghijklmnopabcdefghijklmnop"

MANIFEST = {
    "name": "Example",
    "version": "1.0.0",
    "manifest_version": 3,
    "permissions": ["storage"],
    "host_permissions": ["<all_urls>"],
}
ANALYSIS = {"permissions_analysis": {"storage": "ok"}, "javascript_analysis": {}}


def _bundle(verdict="NEEDS_REVIEW", authority="decision_table", **decision_extra):
    return {
        "decision": {
            "final_verdict": verdict,
            "final_authority": authority,
            "final_reasons": ["Code reads data from pages you visit.", 7],
            "deciding_row": "R4",
            "policy_version": "v0",
            "assessments": [
                {"dimension": "security", "level": "concern", "coverage": "complete"},
                {"dimension": "privacy", "level": "none", "coverage": "complete"},
                {"dimension": "governance", "level": "note", "coverage": "partial"},
            ],
            **decision_extra,
        },
        "decision_table": {
            "authoritative": True,
            "findings": [
                {
                    "claim": "page_read",
                    "dimension": "privacy",
                    "level": "note",
                    "examples": ["src/content.js:12"],
                    "observations": 3,
                },
                {
                    "claim": "network_send",
                    "dimension": "governance",
                    "level": "concern",
                    "examples": ["src/bg.js:40"],
                },
                {"claim": "storage_use", "dimension": "security", "level": "none"},
            ],
        },
        "scoring_v2": {
            "overall_score": 41,
            "risk_level": "high",
            "decision": verdict,
            "gate_results": [
                {
                    "gate_id": "BROAD_ACCESS",
                    "decision": "WARN",
                    "triggered": True,
                    "confidence": 0.9,
                    "reasons": ["Runs on all websites"],
                },
                {"gate_id": "CRITICAL_SAST", "decision": "BLOCK", "triggered": False},
            ],
        },
    }


class TestDecisionContext:
    def test_carries_the_decision_and_no_score(self):
        context = decision_context(_bundle())

        assert context["verdict"] == "NEEDS_REVIEW"
        assert context["reasons"] == ["Code reads data from pages you visit."]
        assert [a["dimension"] for a in context["assessments"]] == [
            "security",
            "privacy",
            "governance",
        ]
        # Findings: graded ones only, worst first, without file locations.
        assert context["findings"] == [
            {"claim": "network_send", "dimension": "governance", "level": "concern"},
            {"claim": "page_read", "dimension": "privacy", "level": "note"},
        ]
        assert context["gates_triggered"] == [
            {"gate_id": "BROAD_ACCESS", "decision": "WARN", "reasons": ["Runs on all websites"]}
        ]
        text = json.dumps(context)
        assert "41" not in text and "score" not in text and "src/" not in text

    def test_the_served_verdict_wins_over_the_bundle(self):
        assert decision_context(_bundle(verdict="BLOCK"), "BLOCK")["verdict"] == "BLOCK"
        # A verdict that does not match the table's decision has no assessments.
        context = decision_context(_bundle(verdict="BLOCK"), "NEEDS_REVIEW")
        assert context["verdict"] == "NEEDS_REVIEW"
        assert context["assessments"] == [] and context["findings"] == []

    @pytest.mark.parametrize("verdict", [None, "", "ERROR", "UNKNOWN", "allow"])
    def test_no_verdict_no_context(self, verdict):
        bundle = _bundle()
        bundle["decision"]["final_verdict"] = verdict
        assert decision_context(bundle) is None
        assert decision_context(None) is None
        assert decision_context("not a bundle") is None

    def test_organization_decisions_get_no_context(self):
        assert decision_context(_bundle(verdict="ALLOW", authority="org_allow_exception")) is None

    def test_a_replay_has_no_assessments_or_findings(self):
        context = decision_context(_bundle(replay_status="incomplete"))
        assert context["verdict"] == "NEEDS_REVIEW"
        assert context["assessments"] == [] and context["findings"] == []

    def test_a_practice_mode_table_gives_no_findings(self):
        bundle = _bundle()
        bundle["decision_table"]["authoritative"] = False
        assert decision_context(bundle)["findings"] == []

    def test_findings_are_capped(self):
        bundle = _bundle()
        bundle["decision_table"]["findings"] = [
            {"claim": f"c{i}", "dimension": "security", "level": "note"} for i in range(40)
        ]
        assert len(decision_context(bundle)["findings"]) == 12


class TestNoScoreFields:
    def test_the_summary_carries_no_score_fields(self):
        """No score exists since phase 7.6: the summary writes no placeholder."""
        import extension_shield.core.summary_generator as sg

        assert not hasattr(sg, "legacy_score")
        for verdict in ("ALLOW", "NEEDS_REVIEW", "BLOCK", None):
            fallback = _fallback_executive_summary(host_scope_label="ALL_WEBSITES", verdict=verdict)
            assert not {"score", "score_label", "overall_security_score", "overall_risk_level"} & set(fallback)


def _llm_reply(payload):
    return SimpleNamespace(content=json.dumps(payload))


GOOD_REPLY = {
    "one_liner": "Needs review: it sends data to a server it does not explain.",
    "why_this_score": [
        "It sends data from pages to an outside server.",
        "It reads content on the pages you visit.",
        "It can run on all websites you visit.",
    ],
    "what_to_watch": ["Runs on all websites; check where data goes."],
}


class TestGenerate:
    def _generate(self, reply, verdict="NEEDS_REVIEW"):
        captured = {}

        def ask(messages):
            captured["prompt"] = "\n".join(m.content for m in messages)
            if isinstance(reply, Exception):
                raise reply
            return _llm_reply(reply)

        summary = decision_summary(decision_context(_bundle(verdict=verdict)), MANIFEST, ANALYSIS)
        result = SummaryGenerator().generate(summary, ask)
        return result, captured.get("prompt")

    def test_the_prompt_has_the_verdict_and_no_score(self):
        result, prompt = self._generate(GOOD_REPLY)

        assert '"verdict": "NEEDS_REVIEW"' in prompt
        assert "network_send" in prompt
        assert "Has code that could send data to outside servers." in prompt
        for absent in ("score_label", '"score"', "HIGH RISK", "41", "overall_security_score"):
            assert absent not in prompt
        assert result["one_liner"] == GOOD_REPLY["one_liner"]

    def test_the_prompt_has_no_free_text_from_the_scan(self):
        """Reasons, file locations and the extension's name stay out of the prompt."""
        _, prompt = self._generate(GOOD_REPLY)

        for absent in (
            "Code reads data from pages you visit.",
            "src/content.js",
            "src/bg.js",
            "BROAD_ACCESS",
            MANIFEST["name"],
            "<all_urls>",
        ):
            assert absent not in prompt
        assert '"host_access": "ALL_WEBSITES"' in prompt and '"storage"' in prompt

    def test_score_fields_from_the_model_are_dropped(self):
        reply = {
            **GOOD_REPLY,
            "score": 99,
            "score_label": "LOW RISK",
            "overall_security_score": 99,
            "overall_risk_level": "low",
        }
        result, _ = self._generate(reply)

        # No score exists since phase 7.6; a model's score fields are never kept.
        assert not {"score", "score_label", "overall_security_score", "overall_risk_level"} & set(result)

    @pytest.mark.parametrize(
        "verdict, text",
        [
            ("NEEDS_REVIEW", "This looks safe to use."),
            ("BLOCK", "Low risk overall."),
            ("ALLOW", "Avoid this extension."),
        ],
    )
    def test_text_that_contradicts_the_verdict_is_not_kept(self, verdict, text):
        result, _ = self._generate({**GOOD_REPLY, "one_liner": text}, verdict=verdict)

        # Nothing is returned, so the report keeps its own text for the verdict.
        assert result is None

    def test_no_verdict_means_no_model_call(self):
        ask = Mock()
        assert SummaryGenerator().generate(None, ask) is None
        assert SummaryGenerator().generate({"verdict": "UNKNOWN"}, ask) is None
        ask.assert_not_called()

    def test_a_model_failure_writes_nothing(self):
        result, _ = self._generate(RuntimeError("provider down"))
        assert result is None

    def test_a_non_object_reply_writes_nothing(self):
        result, _ = self._generate(["not", "an", "object"])
        assert result is None


class TestVerdictFallback:
    @pytest.mark.parametrize("verdict", ["ALLOW", "NEEDS_REVIEW", "BLOCK"])
    @pytest.mark.parametrize("scope", ["ALL_WEBSITES", "SINGLE_DOMAIN", "NONE"])
    def test_text_follows_the_verdict_not_the_score(self, verdict, scope):
        high = _fallback_executive_summary(scope, verdict=verdict)
        low = _fallback_executive_summary(scope, verdict=verdict)

        text_keys = ("one_liner", "why_this_score", "what_to_watch", "summary")
        assert {k: high[k] for k in text_keys} == {k: low[k] for k in text_keys}
        from extension_shield.llm.validators import summary_contradicts_verdict

        assert not summary_contradicts_verdict(
            " ".join([high["one_liner"], *high["why_this_score"]]), verdict
        )
        assert "score" not in high and "score_label" not in high
        assert 1 <= len(high["why_this_score"]) <= 3 and len(high["what_to_watch"]) <= 2

    def test_reasons_lead_the_explanation(self):
        result = _fallback_executive_summary("NONE", verdict="BLOCK", reasons=["Reads saved passwords.", "", 3]
        )
        assert result["why_this_score"][0] == "Reads saved passwords."

    def test_without_a_verdict_the_text_has_no_tone(self):
        for score, label in ((85, "LOW RISK"), (20, "HIGH RISK")):
            assert (
                _fallback_executive_summary("NONE")["one_liner"]
                == "The security decision for this extension is not available."
            )


class TestWorkflowOrder:
    def _state(self, **changes):
        return {
            "scan_source": narration.STORE_SCAN,
            "chrome_extension_path": STORE,
            "analysis_results": ANALYSIS,
            "manifest_data": MANIFEST,
            "governance_bundle": _bundle(),
            "governance_verdict": "NEEDS_REVIEW",
            "workflow_id": "abc",
            **changes,
        }

    def test_no_verdict_skips_narration(self):
        with patch.object(narration, "invoke_with_fallback") as invoke:
            command = nodes.narration_node(
                self._state(governance_bundle=None, governance_verdict="ERROR")
            )
        assert command.goto == CLEANUP_NODE
        assert command.update == {
            "narration": {"verdict": None, "executive_summary": None, "layer_details": None}
        }
        invoke.assert_not_called()

    def test_narration_reads_the_bundle(self):
        with (
            patch.object(SummaryGenerator, "generate", return_value={"one_liner": "x"}) as summary,
            patch.object(LayerDetailsGenerator, "generate", return_value=None) as sections,
        ):
            command = nodes.narration_node(self._state())
        assert command.goto == CLEANUP_NODE
        assert command.update == {
            "narration": {
                "verdict": "NEEDS_REVIEW",
                "executive_summary": {"one_liner": "x"},
                "layer_details": None,
            }
        }
        for generate in (summary, sections):
            told = generate.call_args.args[0]
            assert told["verdict"] == "NEEDS_REVIEW"
            assert set(told) == {
                "verdict",
                "sections",
                "gates_triggered",
                "permissions",
                "host_access",
                "capabilities",
            }

    def test_an_upload_is_not_narrated(self):
        with patch.object(narration, "invoke_with_fallback") as invoke:
            command = nodes.narration_node(
                self._state(scan_source=narration.UPLOAD_SCAN, chrome_extension_path="/tmp/a.zip")
            )
        assert command.update["narration"] == {
            "verdict": None,
            "executive_summary": None,
            "layer_details": None,
        }
        invoke.assert_not_called()

    def test_analysis_goes_to_privacy_and_the_verdict_to_narration(self):
        import inspect
        from extension_shield.workflow import governance_nodes

        analyzer_src = inspect.getsource(nodes.extension_analyzer_node)
        assert "goto=PRIVACY_COMPLIANCE_NODE" in analyzer_src
        assert "NARRATION_NODE" not in analyzer_src
        assert "NARRATION_NODE" not in inspect.getsource(nodes.privacy_compliance_node)
        governance_src = inspect.getsource(governance_nodes.governance_node)
        assert governance_src.count("goto=NARRATION_NODE") == 2
        assert "goto=CLEANUP_NODE" not in governance_src


class TestViewModel:
    """The report view model checks a narrated summary against the verdict, not the score."""

    def _build(self, summary, verdict, authority="decision_table", reasons=None, about=None):
        import extension_shield.core.report_view_model as rvm

        return rvm.build_report_view_model(
            manifest={**MANIFEST, "host_permissions": []},
            analysis_results={},
            metadata={},
            extension_id="abcdefghijklmnopabcdefghijklmnop",
            scan_id="s1",
            governance_verdict=verdict,
            governance_authority=authority,
            governance_reasons=reasons,
            narration={
                "verdict": about or verdict,
                "executive_summary": summary,
                "layer_details": None,
            },
        )

    def test_an_agreeing_summary_is_kept(self):
        narrated = {**GOOD_REPLY, "score": 41, "score_label": "HIGH RISK"}
        report = self._build(narrated, "NEEDS_REVIEW")
        # The text fields only: a score a model returned is not text.
        assert report["raw"]["executive_summary"] == GOOD_REPLY
        assert report["narration"] == {"executive_summary": "model", "layer_details": "scanner"}

    def test_a_contradicting_summary_is_replaced_by_verdict_text(self):
        narrated = {**GOOD_REPLY, "one_liner": "Low risk overall"}
        report = self._build(narrated, "BLOCK", reasons=["Reads saved passwords."])
        result = report["raw"]["executive_summary"]
        assert result["one_liner"] == "Blocked: do not install it without review."
        assert result["why_this_score"][0] == "Reads saved passwords."
        assert report["narration"]["executive_summary"] == "scanner"

    def test_a_summary_about_another_verdict_is_not_shown(self):
        report = self._build(GOOD_REPLY, "NEEDS_REVIEW", about="ALLOW")
        assert report["raw"]["executive_summary"]["one_liner"] == "Needs review before you install it."
        assert report["narration"]["executive_summary"] == "scanner"

    def test_no_narrated_summary_gets_verdict_text(self):
        report = self._build(None, "ALLOW")
        assert report["raw"]["executive_summary"]["one_liner"] == "No issues that need review were found."
        assert report["narration"] == {"executive_summary": "scanner", "layer_details": "scanner"}

    def test_a_summary_left_in_the_analyzer_results_is_not_shown(self):
        """Only the narration argument carries a model's text into the report."""
        import extension_shield.core.report_view_model as rvm

        report = rvm.build_report_view_model(
            manifest={**MANIFEST, "host_permissions": []},
            analysis_results={"executive_summary": GOOD_REPLY, "summary": GOOD_REPLY},
            metadata={},
            extension_id="abcdefghijklmnopabcdefghijklmnop",
            scan_id="s1",
            governance_verdict="NEEDS_REVIEW",
            governance_authority="decision_table",
        )
        assert report["raw"]["executive_summary"]["one_liner"] == "Needs review before you install it."
        assert report["narration"]["executive_summary"] == "scanner"

    def test_the_confidence_label_does_not_follow_the_narration(self):
        with_text = self._build(GOOD_REPLY, "NEEDS_REVIEW")
        without = self._build(None, "NEEDS_REVIEW")
        assert with_text["scorecard"]["confidence"] == without["scorecard"]["confidence"]

    def test_an_organization_decision_keeps_the_earlier_text(self):
        report = self._build(GOOD_REPLY, "ALLOW", authority="org_allow_exception")
        result = report["raw"]["executive_summary"]
        assert result["one_liner"] != "No issues that need review were found."
        assert result["one_liner"] != GOOD_REPLY["one_liner"]
        assert report["narration"]["executive_summary"] == "scanner"


class TestReviewFindings:
    """The model's reply is allowlisted; score sentences never reach it."""

    @pytest.mark.parametrize(
        "extra",
        [
            {"authority": "org_allow_exception"},
            {"decision_authority": "org_allow_exception", "final_verdict": "ALLOW"},
            {"org_policy": {"verdict": "ALLOW"}, "organization_decision": True},
            {"assessments": [], "final_reasons": ["fine"], "confidence": "HIGH"},
        ],
    )
    def test_only_the_three_text_fields_are_kept(self, extra):
        result, _ = TestGenerate()._generate({**GOOD_REPLY, **extra})

        assert set(result) == {
            "one_liner",
            "why_this_score",
            "what_to_watch",
            "summary",
            "key_findings",
            "recommendations",
        }
        assert result["summary"] == GOOD_REPLY["one_liner"]

    @pytest.mark.parametrize(
        "reply",
        [
            {**GOOD_REPLY, "one_liner": {"text": "x"}},
            {**GOOD_REPLY, "why_this_score": "one string"},
            {**GOOD_REPLY, "why_this_score": ["ok", {"authority": "org"}]},
            {**GOOD_REPLY, "what_to_watch": [1, 2]},
            {k: v for k, v in GOOD_REPLY.items() if k != "why_this_score"},
        ],
    )
    def test_a_reply_of_the_wrong_shape_writes_nothing(self, reply):
        result, _ = TestGenerate()._generate(reply)
        assert result is None

    def test_score_sentences_are_dropped_from_reasons(self):
        bundle = _bundle()
        bundle["decision"]["final_reasons"] = [
            "Overall score 41/100 below threshold",
            "Security score is low",
            "Sends data to external servers",
            "Rated 3/100 by the engine",
        ]
        bundle["scoring_v2"]["gate_results"][0]["reasons"] = ["Score capped at 60", "Broad access"]
        context = decision_context(bundle)

        assert context["reasons"] == ["Sends data to external servers"]
        assert context["gates_triggered"][0]["reasons"] == ["Broad access"]

        _, prompt = TestGenerate()._generate(GOOD_REPLY)
        assert "/100" not in prompt
        # A model is told no reason at all, with or without a score in it.
        summary = decision_summary(context, MANIFEST, ANALYSIS)
        assert "Sends data to external servers" not in json.dumps(summary)
        assert "Broad access" not in json.dumps(summary)

    def test_score_sentences_stay_out_of_the_fallback(self):
        result = _fallback_executive_summary("NONE",
            verdict="BLOCK",
            reasons=["Overall score 41/100 below threshold", "Reads saved passwords."],
        )
        assert result["why_this_score"][0] == "Reads saved passwords."
        assert "41" not in " ".join(result["why_this_score"] + [result["one_liner"]])

    @pytest.mark.parametrize("where", ["bundle", "decision", "scoring_v2"])
    @pytest.mark.parametrize("key", ["authority", "final_authority", "decision_authority"])
    def test_any_organization_authority_key_gives_no_context(self, where, key):
        bundle = _bundle(verdict="ALLOW")
        target = bundle if where == "bundle" else bundle[where]
        target[key] = "org_allow_exception"
        assert decision_context(bundle) is None

    def test_allow_all_websites_draft_passes_the_allow_check(self):
        from extension_shield.llm.validators import validate_summary

        draft = _fallback_executive_summary("ALL_WEBSITES", verdict="ALLOW")
        result = validate_summary(
            output={k: draft[k] for k in ("one_liner", "why_this_score", "what_to_watch")},
            verdict="ALLOW",
            host_scope_label="ALL_WEBSITES",
            capability_flags={},
        )
        assert result.ok, result.reasons
