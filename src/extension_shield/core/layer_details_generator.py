"""
Layer Details Generator

Writes the plain-English text for each report section (Security, Privacy,
Governance) with the model, from the decision summary
(``narration.decision_summary``): each section's assessment and findings. The
model is never given a score, the package or its listing. Returns None when the
text cannot be written or fails validation; callers then use the deterministic
text in ``layer_text``.
"""

import json
import logging
from typing import Any, Callable, Dict, List, Optional

from extension_shield.core.prompt_helpers import json_block

from langchain_core.prompts import PromptTemplate
from langchain_core.output_parsers import JsonOutputParser

from extension_shield.core.layer_text import (
    DIMENSIONS,
    MAX_KEY_POINTS,
    MAX_WHAT_TO_WATCH,
    permission_facts,
    tone_contradictions,
)
from extension_shield.llm.prompts import get_prompts
from extension_shield.llm.validators import ValidationResult, score_text
from extension_shield.utils.log_safety import describe

logger = logging.getLogger(__name__)

# Which section a gate belongs to.
GATE_SECTION = {
    "CRITICAL_SAST": "security",
    "MANIFEST_POSTURE": "security",
    "SENSITIVE_EXFIL": "privacy",
    "CAPTURE_SIGNALS": "privacy",
    "PURPOSE_MISMATCH": "governance",
    "TOS_VIOLATION": "governance",
}

_BANNED_PHRASES = [
    "score is based on",
    "this analysis",
    "capabilities indicate",
    "review the notes",
    "code signals",
    "store metadata",
]

_COMMON_PERMISSIONS = [
    "cookies", "webRequest", "activeTab", "tabs", "storage", "history",
    "bookmarks", "webNavigation", "webRequestBlocking", "proxy",
    "<all_urls>", "https://*/*", "*://*/*",
]

_STOPWORDS = {
    "could", "about", "their", "there", "which", "these", "those", "other", "every",
    "matches", "pattern", "found", "check", "checks", "extension", "using", "needs",
}


def _string_list(value: Any, limit: int) -> Optional[List[str]]:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        return None
    return [v for v in value if v.strip()][:limit]


class LayerDetailsGenerator:
    """Writes the section texts from the section assessments."""

    @staticmethod
    def _section_gates(gates: Any, dimension: str) -> List[Dict[str, Any]]:
        out = []
        for gate in gates or []:
            if isinstance(gate, dict) and GATE_SECTION.get(gate.get("gate_id")) == dimension:
                out.append({"gate_id": gate["gate_id"], "decision": gate.get("decision")})
        return out

    def _section_blocks(self, sections: Dict[str, Dict[str, Any]], gates: Any) -> Dict[str, Any]:
        return {
            dimension: {
                "level": sections[dimension]["level"],
                "coverage": sections[dimension]["coverage"],
                "findings": [
                    {"level": f["level"], "text": f["text"]}
                    for f in sections[dimension]["findings"]
                ],
                "gates": self._section_gates(gates, dimension),
            }
            for dimension in DIMENSIONS
        }

    def _get_layer_details_prompt_template(self, summary: Dict[str, Any]) -> PromptTemplate:
        """Build the section text prompt from the decision summary."""
        prompt_text = get_prompts("layer_details_generation").get("layer_details_generation", "")
        if not prompt_text:
            raise ValueError("layer_details_generation prompt not found")

        blocks = self._section_blocks(summary["sections"], summary.get("gates_triggered"))
        variables = {
            "security_json": json_block(blocks["security"]),
            "privacy_json": json_block(blocks["privacy"]),
            "governance_json": json_block(blocks["governance"]),
            "permissions_json": json.dumps(summary.get("permissions") or []),
            "host_access_json": json.dumps(summary.get("host_access") or "NONE"),
            "capabilities_json": json.dumps(summary.get("capabilities") or []),
        }
        return PromptTemplate(
            input_variables=list(variables),
            template=prompt_text,
            template_format="jinja2",
        ).partial(**variables)

    def generate(
        self, summary: Optional[Dict[str, Any]], ask: Callable[[Any], Any]
    ) -> Optional[Dict]:
        """
        Write the section texts.

        Args:
            summary: The decision, as ``narration.decision_summary`` gives it:
                each section's assessment and findings, the triggered gates and
                the permissions Chrome defines. The model is sent nothing else.
                Without section assessments no text is written.
            ask: Sends the prompt's messages to a model and returns its reply.

        Returns:
            {"security" | "privacy" | "governance":
                {"one_liner": str, "key_points": [str], "what_to_watch": [str]}}
            or None.
        """
        sections = (summary or {}).get("sections")
        if not isinstance(sections, dict) or set(sections) != set(DIMENSIONS):
            logger.info("No section assessments; not writing section texts")
            return None
        gates = summary.get("gates_triggered")
        # The permissions the model was told about, in the shape the checks read.
        told = {"permissions": list(summary.get("permissions") or [])}

        try:
            prompt = self._get_layer_details_prompt_template(summary)
            response = ask(prompt.format_prompt().to_messages())
            reply = JsonOutputParser().parse(
                response.content if hasattr(response, "content") else str(response)
            )
        except Exception as exc:
            logger.warning("Layer details generation failed: %s", describe(exc))
            return None

        return self.checked(reply, sections, gates, told)

    def checked(
        self, reply: Any, sections: Dict[str, Dict[str, Any]], gates: Any, manifest: Dict
    ) -> Optional[Dict[str, Dict[str, Any]]]:
        """The section texts in ``reply`` when they may be shown, else None.

        Only the three sections and their three text fields are kept. They must
        fit the lengths, agree with each section's assessment, state no score
        and refer to a real finding.
        """
        layer_details = self._allowlisted(reply)
        if layer_details is None:
            logger.warning("Layer details reply had the wrong shape")
            return None

        validation = self._validate_layer_details(layer_details, sections, gates, manifest)
        if not validation.ok:
            logger.info(
                "Layer details rejected (%d reasons); using the deterministic text",
                len(validation.reasons),
            )
            return None
        return layer_details

    @staticmethod
    def _allowlisted(reply: Any) -> Optional[Dict[str, Dict[str, Any]]]:
        """Keep only the three sections and their three text fields."""
        if not isinstance(reply, dict):
            return None
        out = {}
        for dimension in DIMENSIONS:
            section = reply.get(dimension)
            if not isinstance(section, dict) or not isinstance(section.get("one_liner"), str):
                return None
            key_points = _string_list(section.get("key_points", []), MAX_KEY_POINTS)
            what_to_watch = _string_list(section.get("what_to_watch", []), MAX_WHAT_TO_WATCH)
            if key_points is None or what_to_watch is None:
                return None
            out[dimension] = {
                "one_liner": section["one_liner"],
                "key_points": key_points,
                "what_to_watch": what_to_watch,
            }
        return out

    def _validate_layer_details(
        self,
        output: Dict[str, Dict[str, Any]],
        sections: Dict[str, Dict[str, Any]],
        gates: Any,
        manifest: Dict,
    ) -> ValidationResult:
        """Validate the allowlisted section texts."""
        reasons = []
        for dimension in DIMENSIONS:
            data = output[dimension]
            if len(data["one_liner"]) > 150:
                reasons.append(f"{dimension}.one_liner exceeds 150 characters")
            for name in ("key_points", "what_to_watch"):
                for i, bullet in enumerate(data[name]):
                    if len(bullet) > 120:
                        reasons.append(f"{dimension}.{name}[{i}] exceeds 120 characters")
            text = " ".join([data["one_liner"], *data["key_points"], *data["what_to_watch"]])
            contradicting = tone_contradictions(text, sections[dimension]["level"])
            if contradicting:
                reasons.append(
                    f"{dimension} is {sections[dimension]['level']} but says {contradicting}"
                )
            for found in score_text(text):
                reasons.append(f"{dimension} states a score: '{found}'")

        all_text = json.dumps(output).lower()
        reasons.extend(
            f"Contains generic filler phrase: '{p}'" for p in _BANNED_PHRASES if p in all_text
        )

        # Key points state findings, so each must name one; what_to_watch is advice.
        signals = [s.lower() for s in self._concrete_signals(sections, gates, manifest)]
        for dimension in DIMENSIONS:
            for i, bullet in enumerate(output[dimension]["key_points"]):
                if not any(s in bullet.lower() for s in signals):
                    reasons.append(f"{dimension}.key_points[{i}] lacks concrete signal reference")
        return ValidationResult(ok=not reasons, reasons=reasons)

    @staticmethod
    def _concrete_signals(
        sections: Dict[str, Dict[str, Any]], gates: Any, manifest: Dict
    ) -> List[str]:
        """Words a bullet may use to show it refers to a real finding."""
        signals = list(_COMMON_PERMISSIONS)
        for gate in gates or []:
            if isinstance(gate, dict) and isinstance(gate.get("gate_id"), str):
                signals.append(gate["gate_id"])
        for key in ("permissions", "host_permissions"):
            values = manifest.get(key) if isinstance(manifest, dict) else None
            signals.extend(v for v in values or [] if isinstance(v, str))
        texts = [f["text"] for section in sections.values() for f in section["findings"]]
        for dimension in DIMENSIONS:
            texts.extend(permission_facts(dimension, manifest))
        for text in texts:
            signals.extend(
                w for w in text.lower().strip(".").split() if len(w) > 4 and w not in _STOPWORDS
            )
        return signals
