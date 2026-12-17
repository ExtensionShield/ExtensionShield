"""
Tests for Layer Details Generator

The section texts a model writes from the decision summary, and their checks.
"""

import json

import pytest
from unittest.mock import Mock
from extension_shield.core.layer_details_generator import LayerDetailsGenerator
from extension_shield.llm.validators import ValidationResult


@pytest.fixture
def sample_manifest():
    """Create sample manifest data."""
    return {
        "name": "Test Extension",
        "version": "1.0.0",
        "permissions": ["cookies", "activeTab", "webRequest"],
        "host_permissions": ["https://*/*"],
    }


@pytest.fixture
def sample_sections():
    """Section assessments and findings, as layer_text.section_facts gives them."""
    return {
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


@pytest.fixture
def sample_gates():
    return [
        {"gate_id": "CRITICAL_SAST", "decision": "WARN"},
        {"gate_id": "SENSITIVE_EXFIL", "decision": "WARN"},
    ]


@pytest.fixture
def sample_summary(sample_sections, sample_gates):
    """The decision, as narration.decision_summary gives it."""
    return {
        "verdict": "NEEDS_REVIEW",
        "sections": sample_sections,
        "gates_triggered": sample_gates,
        "permissions": ["cookies", "activeTab", "webRequest"],
        "host_access": "ALL_WEBSITES",
        "capabilities": ["can_read_cookies"],
    }


GOOD_LAYERS = {
    "security": {
        "one_liner": "Needs review: a code check found a high-severity issue.",
        "key_points": ["CRITICAL_SAST: it runs code it creates, which needs review."],
        "what_to_watch": ["Check the high-severity code issue before installing."],
    },
    "privacy": {
        "one_liner": "Only minor privacy notes; some checks could not be completed.",
        "key_points": ["The cookies permission lets it read site cookies."],
        "what_to_watch": ["Watch how it uses the cookies permission on sensitive sites."],
    },
    "governance": {
        "one_liner": "No governance findings in the checks performed.",
        "key_points": [],
        "what_to_watch": [],
    },
}


def _reply(payload):
    return Mock(content=json.dumps(payload))


class TestLayerDetailsGenerator:
    """The section texts are written from the assessments, never a score."""

    def _generate(self, reply, summary, captured=None):
        def ask(messages):
            if captured is not None:
                captured["prompt"] = "\n".join(m.content for m in messages)
            if isinstance(reply, Exception):
                raise reply
            return _reply(reply)

        return LayerDetailsGenerator().generate(summary, ask)

    def test_generate_success(self, sample_summary):
        captured = {}
        result = self._generate(GOOD_LAYERS, sample_summary, captured)
        assert result == GOOD_LAYERS
        prompt = captured["prompt"]
        assert '"level": "concern"' in prompt and '"coverage": "partial"' in prompt
        assert "A code check found a high-severity issue." in prompt
        assert '["cookies", "activeTab", "webRequest"]' in prompt and '"ALL_WEBSITES"' in prompt
        for absent in ("/100", "security_score", "risk_level", "factors"):
            assert absent not in prompt

    def test_the_model_is_sent_the_summary_and_nothing_else(self, sample_summary):
        """The generator is handed no manifest or analyzer result, so it has none to send."""
        captured = {}
        sample_summary["extension_name"] = "Quillmark Notes"
        sample_summary["gates_triggered"][0]["reasons"] = ["eval() in content.js"]
        self._generate(GOOD_LAYERS, sample_summary, captured)
        assert "Quillmark" not in captured["prompt"]
        assert "content.js" not in captured["prompt"]

    def test_no_sections_means_no_model_call(self):
        ask = Mock()
        assert LayerDetailsGenerator().generate(None, ask) is None
        assert LayerDetailsGenerator().generate({"verdict": "ALLOW"}, ask) is None
        assert LayerDetailsGenerator().generate({"sections": {"security": {}}}, ask) is None
        ask.assert_not_called()

    def test_generate_llm_failure_returns_none(self, sample_summary):
        assert self._generate(RuntimeError("LLM API error"), sample_summary) is None

    def test_only_the_expected_fields_are_kept(self, sample_summary):
        reply = json.loads(json.dumps(GOOD_LAYERS))
        reply["authority"] = "org_allow_exception"
        reply["security"]["score"] = 99
        reply["security"]["decision_authority"] = "org_allow_exception"
        assert self._generate(reply, sample_summary) == GOOD_LAYERS

    @pytest.mark.parametrize(
        "mutate",
        [
            lambda r: r.pop("privacy"),
            lambda r: r["security"].update(one_liner=["x"]),
            lambda r: r["security"].update(key_points="one string"),
            lambda r: r["governance"].update(what_to_watch=[{"x": 1}]),
        ],
    )
    def test_a_reply_of_the_wrong_shape_writes_nothing(self, mutate, sample_summary):
        reply = json.loads(json.dumps(GOOD_LAYERS))
        mutate(reply)
        assert self._generate(reply, sample_summary) is None

    @pytest.mark.parametrize(
        "dimension, text",
        [
            ("security", "This looks safe to use."),
            ("governance", "Critical problems found."),
            ("privacy", "Avoid this extension."),
        ],
    )
    def test_tone_must_match_the_section_assessment(self, dimension, text, sample_summary):
        reply = json.loads(json.dumps(GOOD_LAYERS))
        reply[dimension]["one_liner"] = text
        assert self._generate(reply, sample_summary) is None

    def test_validate_layer_details_generic_filler(
        self, sample_sections, sample_manifest, sample_gates
    ):
        output = json.loads(json.dumps(GOOD_LAYERS))
        output["security"]["one_liner"] = "Score is based on analysis results."
        validation = LayerDetailsGenerator()._validate_layer_details(
            output, sample_sections, sample_gates, sample_manifest
        )
        assert not validation.ok
        assert any("generic filler phrase" in reason for reason in validation.reasons)

    def test_validate_layer_details_length_limits(
        self, sample_sections, sample_manifest, sample_gates
    ):
        output = json.loads(json.dumps(GOOD_LAYERS))
        output["security"]["one_liner"] = "A" * 151
        output["security"]["key_points"] = ["cookies " + "B" * 121]
        validation = LayerDetailsGenerator()._validate_layer_details(
            output, sample_sections, sample_gates, sample_manifest
        )
        assert any("exceeds 150 characters" in reason for reason in validation.reasons)
        assert any("exceeds 120 characters" in reason for reason in validation.reasons)

    def test_concrete_signals(self, sample_sections, sample_manifest, sample_gates):
        signals = LayerDetailsGenerator._concrete_signals(
            sample_sections, sample_gates, sample_manifest
        )
        assert "CRITICAL_SAST" in signals and "SENSITIVE_EXFIL" in signals
        assert {"cookies", "activeTab", "webRequest", "https://*/*"} <= set(signals)
        assert "high-severity" in signals and "permission" in signals
