"""
Tests for the Trust Contract: served verdict ↔ summary text.

Validates that:
1. _fallback_executive_summary() follows the served verdict and never reads the score.
2. Without a verdict the text states access facts only, with no risk tone.
3. Old-format summaries (using "summary" key instead of "one_liner") are checked
   against the verdict like new ones.
"""

import pytest

from extension_shield.core.report_view_model import _fallback_executive_summary
from extension_shield.llm.validators import summary_contradicts_verdict

VERDICTS = ("ALLOW", "NEEDS_REVIEW", "BLOCK")
LABELS = ("LOW RISK", "MEDIUM RISK", "HIGH RISK")


class TestFallbackExecutiveSummary:
    """The deterministic fallback follows the verdict, whatever the score says."""

    @pytest.mark.parametrize("verdict", VERDICTS)
    @pytest.mark.parametrize("score,label", [(95, "LOW RISK"), (60, "MEDIUM RISK"), (10, "HIGH RISK")])
    def test_text_never_depends_on_score(self, verdict, score, label):
        result = _fallback_executive_summary(
            score=score, score_label=label, host_scope_label="NONE", verdict=verdict
        )
        baseline = _fallback_executive_summary(
            score=50, score_label="MEDIUM RISK", host_scope_label="NONE", verdict=verdict
        )
        for key in ("one_liner", "why_this_score", "what_to_watch"):
            assert result[key] == baseline[key]
        assert not summary_contradicts_verdict(result["one_liner"], verdict)

    @pytest.mark.parametrize("score,label", [(95, "LOW RISK"), (60, "MEDIUM RISK"), (10, "HIGH RISK")])
    def test_no_verdict_has_no_risk_tone(self, score, label):
        result = _fallback_executive_summary(score=score, score_label=label, host_scope_label="NONE")
        text = " ".join([result["one_liner"], *result["why_this_score"], *result["what_to_watch"]])
        for word in ("low risk", "high risk", "caution", "safe", "avoid"):
            assert word not in text.lower()

    @pytest.mark.parametrize("label", LABELS)
    def test_fallback_summary_field_matches_one_liner(self, label):
        """Legacy 'summary' key must equal 'one_liner' (they are aliases)."""
        result = _fallback_executive_summary(score=50, score_label=label, host_scope_label="NONE")
        assert result["summary"] == result["one_liner"]

    def test_all_websites_only_in_what_to_watch(self):
        result = _fallback_executive_summary(
            score=85, score_label="LOW RISK", host_scope_label="ALL_WEBSITES", verdict="ALLOW"
        )
        assert any("all websites" in w.lower() for w in result["what_to_watch"])
        assert not summary_contradicts_verdict(result["one_liner"], "ALLOW")

    @pytest.mark.parametrize("verdict", (None, *VERDICTS))
    def test_fallback_returns_required_keys(self, verdict):
        result = _fallback_executive_summary(
            score=50, score_label="MEDIUM RISK", host_scope_label="NONE", verdict=verdict
        )
        for key in (
            "one_liner",
            "why_this_score",
            "what_to_watch",
            "confidence",
            "score",
            "score_label",
            "summary",
            "key_findings",
            "recommendations",
        ):
            assert key in result, f"Missing key: {key}"
        assert 1 <= len(result["why_this_score"]) <= 3
        assert len(result["what_to_watch"]) <= 2


class TestOldFormatSummaryDetection:
    """
    Old LLM summaries stored in DB use { "summary": "..." } instead of
    { "one_liner": "..." }. The check reads both keys against the verdict.
    """

    def test_old_format_alarm_text_detected_on_allow(self):
        old_format = {"summary": "This extension poses a high risk due to broad permissions."}
        text = old_format.get("one_liner", "") or old_format.get("summary", "")
        assert summary_contradicts_verdict(text, "ALLOW")

    def test_old_format_reassuring_text_detected_on_block(self):
        old_format = {"summary": "Low risk overall; appears safe for general use."}
        text = old_format.get("one_liner", "") or old_format.get("summary", "")
        assert summary_contradicts_verdict(text, "BLOCK")
