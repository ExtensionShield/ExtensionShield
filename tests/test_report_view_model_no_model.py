"""
The report builder never calls a model.

Reports are built when a scan completes and again when a report is read or
rebuilt. Two surfaces once called a model from here, the section texts and the
unified consumer summary, so opening a report could send a request to a model
provider. The builder now writes every text itself, and shows a model's text
only when the narration step hands it one.
"""

import pytest

import extension_shield.core.report_view_model as rvm
import extension_shield.llm.clients as clients
import extension_shield.llm.clients.fallback as fallback

VALID_EXT_ID = "abcdefghijklmnopabcdefghijklmnop"  # 32 chars in [a-p]
MANIFEST = {
    "name": "No Model Example",
    "version": "1.0.0",
    "manifest_version": 3,
    "permissions": ["storage"],
    "host_permissions": [],
}
NARRATION = {
    "verdict": "NEEDS_REVIEW",
    "executive_summary": {
        "one_liner": "Needs review: check its findings before you install it.",
        "why_this_score": ["Some findings need a person to review them."],
        "what_to_watch": ["Watch for updates that add new permissions."],
    },
    "layer_details": None,
}


@pytest.fixture
def model_client_uses(monkeypatch):
    """Every use of a model client, however it is reached: each one checks for a permit first."""
    uses = []

    def record():
        uses.append("model client used")
        raise AssertionError("The report builder must not use a model client")

    monkeypatch.setattr(fallback, "require_permit", record)
    monkeypatch.setattr(clients, "require_permit", record)
    return uses


@pytest.mark.parametrize("narration", [None, NARRATION])
def test_building_a_report_uses_no_model_client(model_client_uses, narration):
    report = rvm.build_report_view_model(
        manifest=MANIFEST,
        analysis_results={},
        metadata={},
        extension_id=VALID_EXT_ID,
        scan_id="s1",
        governance_verdict="NEEDS_REVIEW",
        governance_authority="decision_table",
        narration=narration,
    )

    assert model_client_uses == []
    # The unified summary is the scanner's own text.
    assert report["unified_summary"]["source"] == "fallback"
    # The section texts are fully populated without a model.
    assert set(report["layer_details"].keys()) == {"security", "privacy", "governance"}
    # Core surfaces are present.
    assert "scorecard" in report
    assert "consumer_summary" in report
    assert set(report["consumer_insights"].keys()) == {"safety_label", "scenarios", "top_drivers"}
    # The report says which texts a model wrote.
    assert report["narration"] == {
        "executive_summary": "model" if narration else "scanner",
        "layer_details": "scanner",
    }


def test_the_builder_takes_no_switch_for_model_use():
    """There is nothing to switch: no caller can ask it to use a model."""
    import inspect

    assert "skip_llm" not in inspect.signature(rvm.build_report_view_model).parameters
    assert "skip_llm" not in inspect.signature(rvm.build_unified_consumer_summary).parameters
    for name in ("SummaryGenerator", "invoke_with_fallback", "get_chat_llm_client"):
        assert not hasattr(rvm, name)


def test_the_unified_summary_is_the_scanners_own(model_client_uses):
    out = rvm.build_unified_consumer_summary(
        report_view_model={
            "scorecard": {"score": 40, "score_label": "MEDIUM RISK"},
            "evidence": {"host_access_summary": {}, "capability_flags": {}},
            "layer_details": {},
            "highlights": {},
            "meta": {"name": "X"},
        },
        scoring_v2={"decision": "BLOCK"},
    )
    assert model_client_uses == []
    assert out["source"] == "fallback"
    # Verdict-aware: a BLOCK must not be softened.
    blob = (out["headline"] + " " + out["recommendation"]).lower()
    assert any(p in blob for p in ["blocked", "not safe", "do not install"])


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
