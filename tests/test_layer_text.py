"""Section texts come from the table's assessments and findings, never a score."""

import pytest

from extension_shield.api.payload_helpers import build_report_view_model_safe
from extension_shield.core import layer_text
from extension_shield.core.layer_text import (
    CLAIM_TEXT,
    claim_text,
    layer_details_from_assessments,
    section_facts,
    tone_contradictions,
)
from extension_shield.scoring.decision_table import POLICY

ASSESSMENTS = [
    {"dimension": "security", "level": "concern", "coverage": "complete"},
    {"dimension": "privacy", "level": "none", "coverage": "partial"},
    {"dimension": "governance", "level": "violation", "coverage": "complete"},
]
FINDINGS = [
    {"claim": "unclassified_code_finding.error", "dimension": "security", "level": "concern"},
    {"claim": "rulepack.advisory:CWS_LIMITED_USE::R1", "dimension": "governance", "level": "note"},
    {"claim": "protected_service_automation", "dimension": "governance", "level": "violation"},
    {"claim": "not_a_known_claim", "dimension": "governance", "level": "concern"},
]


def _context(assessments=ASSESSMENTS, findings=FINDINGS, verdict="BLOCK"):
    return {
        "verdict": verdict,
        "reasons": [],
        "assessments": assessments,
        "findings": findings,
        "gates_triggered": [],
    }


class TestClaimText:
    def test_every_policy_claim_has_text(self):
        assert set(POLICY["claims"]) <= set(CLAIM_TEXT)

    def test_rulepack_claims_by_class(self):
        assert claim_text("rulepack.block:X::R1") == layer_text.RULEPACK_TEXT["block"]
        assert claim_text("rulepack.review:X::R4") == layer_text.RULEPACK_TEXT["review"]
        assert claim_text("rulepack.other:X") is None
        assert claim_text(None) is None and claim_text("nope") is None

    def test_texts_use_capability_wording(self):
        text = " ".join(CLAIM_TEXT.values()).lower()
        for phrase in ("sends your data out", "may leak", "send sensitive data", "score"):
            assert phrase not in text

    def test_combined_findings_state_only_what_matched(self):
        # Fires on two of several signals: never assert a missing policy as fact.
        assert "privacy policy" not in CLAIM_TEXT["undisclosed_data_exposure"].lower()
        # Static indicators say what code could do.
        assert CLAIM_TEXT["external_code"].startswith("Has code that could")
        # Also fires when the behavior is only corroborated.
        assert "located" not in CLAIM_TEXT["malicious_behavior_confirmed"]


class TestSectionFacts:
    def test_assessments_and_findings_by_section(self):
        sections = section_facts(_context())
        assert sections["security"]["level"] == "concern"
        assert sections["privacy"] == {"level": "none", "coverage": "partial", "findings": []}
        # Worst first; unknown claims dropped.
        assert [f["claim"] for f in sections["governance"]["findings"]] == [
            "protected_service_automation",
            "rulepack.advisory:CWS_LIMITED_USE::R1",
        ]

    @pytest.mark.parametrize(
        "context",
        [
            None,
            "x",
            _context(assessments=[]),
            _context(assessments=ASSESSMENTS[:2]),
            _context(assessments=[{**ASSESSMENTS[0], "level": "high"}, *ASSESSMENTS[1:]]),
        ],
    )
    def test_no_complete_assessments_no_sections(self, context):
        assert section_facts(context) is None


class TestDeterministicText:
    def test_text_follows_level_and_coverage(self):
        details = layer_details_from_assessments(
            section_facts(_context()), {"permissions": ["cookies", "history"]}
        )
        assert details["security"]["one_liner"] == (
            "Security findings that need review before you install it."
        )
        assert details["security"]["key_points"] == ["A code check found a high-severity issue."]
        assert details["privacy"]["one_liner"] == "No privacy findings in the checks performed."
        assert details["privacy"]["key_points"] == [
            "It can read site cookies.",
            "It can read browsing history.",
        ]
        assert layer_text._PARTIAL in details["privacy"]["what_to_watch"]
        assert details["governance"]["one_liner"] == "A serious governance finding."
        assert details["governance"]["what_to_watch"][0].startswith("Do not install")

    def test_coverage_none(self):
        assessments = [{**a, "coverage": "none"} for a in ASSESSMENTS]
        details = layer_details_from_assessments(section_facts(_context(assessments=assessments)))
        assert details["security"]["one_liner"] == (
            "The security checks could not be completed for this report."
        )

    @pytest.mark.parametrize("level", ["none", "note", "concern", "violation"])
    @pytest.mark.parametrize("coverage", ["complete", "partial", "none"])
    def test_deterministic_text_never_contradicts_its_level(self, level, coverage):
        assessments = [
            {"dimension": d, "level": level, "coverage": coverage}
            for d in ("security", "privacy", "governance")
        ]
        findings = (
            [
                {"claim": c, "dimension": POLICY["claims"][c]["dimension"], "level": level}
                for c in POLICY["claims"]
            ]
            if level != "none"
            else []
        )
        details = layer_details_from_assessments(
            section_facts(_context(assessments=assessments, findings=findings)),
            {"permissions": ["cookies", "proxy"]},
        )
        for section in details.values():
            text = " ".join(
                [section["one_liner"], *section["key_points"], *section["what_to_watch"]]
            )
            assert tone_contradictions(text, level) == [], text
            assert len(section["key_points"]) <= 4 and len(section["what_to_watch"]) <= 3
            assert "score" not in text.lower() and "/100" not in text


class TestReportBuilder:
    """The report's section texts use the assessments when the table decided."""

    MANIFEST = {
        "name": "X",
        "version": "1.0",
        "manifest_version": 3,
        "permissions": ["storage"],
        "host_permissions": [],
    }

    def _payload(self, authority="decision_table", **decision_extra):
        return {
            "governance_bundle": {
                "decision": {
                    "final_verdict": "BLOCK",
                    "final_authority": authority,
                    "final_reasons": ["Blocked"],
                    "deciding_row": "R1",
                    "policy_version": "v0",
                    "assessments": ASSESSMENTS,
                    **decision_extra,
                },
                "decision_table": {"authoritative": True, "findings": FINDINGS},
                "scoring_v2": {
                    "overall_score": 88,
                    "risk_level": "low",
                    "decision": "BLOCK",
                    "decision_authority": authority,
                },
            },
            "final_verdict": "BLOCK",
            "final_authority": authority,
            "decision_authority": authority,
        }

    def _layers(self, payload):
        report = build_report_view_model_safe(
            manifest=self.MANIFEST,
            analysis_results={"permissions_analysis": {}},
            metadata={},
            extension_id="abcdefghijklmnopabcdefghijklmnop",
            scan_id="s",
            skip_llm=True,
            decision_payload=payload,
        )
        return report["layer_details"]

    def test_table_decision_uses_the_assessments(self):
        layers = self._layers(self._payload())
        assert layers["governance"]["one_liner"] == "A serious governance finding."
        assert layers["security"]["key_points"] == ["A code check found a high-severity issue."]

    @pytest.mark.parametrize(
        ("payload", "one_liner"),
        [
            ({"replay_status": "incomplete"}, "Assessment unavailable. Rescan needed."),
            ({"authority": "org_block"}, "Assessment unavailable for this decision."),
        ],
    )
    def test_without_served_assessments_the_text_is_neutral(self, payload, one_liner):
        layers = self._layers(self._payload(**payload))
        assert set(layers) == {"security", "privacy", "governance"}
        for dimension, layer in layers.items():
            # Never claims findings are listed when a section has none.
            assert layer["one_liner"] == one_liner
            assert "listed" not in layer["one_liner"]
            assert layer["what_to_watch"] == ["Watch for updates that add new permissions or site access."]


@pytest.mark.parametrize("level", ["none", "note", "concern", "violation"])
@pytest.mark.parametrize("coverage", ["complete", "partial", "none"])
@pytest.mark.parametrize(
    "permissions", [[], ["storage"], ["cookies", "nativeMessaging", "debugger", "geolocation"]]
)
def test_the_validator_accepts_the_deterministic_text(level, coverage, permissions):
    from extension_shield.core.layer_details_generator import LayerDetailsGenerator

    assessments = [
        {"dimension": d, "level": level, "coverage": coverage}
        for d in ("security", "privacy", "governance")
    ]
    findings = (
        [
            {"claim": c, "dimension": POLICY["claims"][c]["dimension"], "level": level}
            for c in list(POLICY["claims"])[::3]
        ]
        if level != "none"
        else []
    )
    sections = section_facts(_context(assessments=assessments, findings=findings))
    manifest = {"permissions": permissions, "host_permissions": ["<all_urls>"]}
    details = layer_details_from_assessments(sections, manifest)
    gates = [{"gate_id": "PURPOSE_MISMATCH", "decision": "WARN", "reasons": []}]
    result = LayerDetailsGenerator()._validate_layer_details(details, sections, gates, manifest)
    assert result.ok, result.reasons
