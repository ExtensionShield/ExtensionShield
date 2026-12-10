"""
Layer Details Generator

Writes the plain-English text for each report section (Security, Privacy,
Governance) with the model, from the section's assessment and findings. The
model is never given a score. Returns None when the text cannot be written or
fails validation; callers then use the deterministic text in ``layer_text``.
"""

import os
import json
import logging
from typing import Any, Dict, List, Optional

from dotenv import load_dotenv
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
from extension_shield.llm.clients.fallback import invoke_with_fallback
from extension_shield.llm.validators import ValidationResult, score_text

load_dotenv()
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
    def _json_block(value: Any) -> str:
        """Serialize a value to a stable JSON block for the prompt."""
        try:
            return json.dumps(value or {}, indent=2, sort_keys=True, ensure_ascii=True)
        except (TypeError, ValueError):
            return json.dumps(str(value), ensure_ascii=True)

    @staticmethod
    def _section_gates(gates: Any, dimension: str) -> List[Dict[str, Any]]:
        out = []
        for gate in gates or []:
            if isinstance(gate, dict) and GATE_SECTION.get(gate.get("gate_id")) == dimension:
                out.append(
                    {
                        "gate_id": gate["gate_id"],
                        "decision": gate.get("decision"),
                        "reasons": gate.get("reasons") or [],
                    }
                )
        return out

    @staticmethod
    def _classify_host_access_scope(manifest: Dict) -> Dict[str, Any]:
        """Classify host access scope from manifest data."""
        broad_patterns = ["<all_urls>", "*://*/*", "http://*/*", "https://*/*", "file:///*"]
        host_permissions = manifest.get("host_permissions", [])
        if not host_permissions:
            permissions = manifest.get("permissions", [])
            url_indicators = ["://", "*://", "http://", "https://", "file://", "ftp://", "<all_urls>"]
            host_permissions = [
                p for p in permissions
                if isinstance(p, str) and any(ind in p for ind in url_indicators)
            ]
        if any(any(p in str(perm) for p in broad_patterns) for perm in host_permissions):
            return {"host_scope_label": "ALL_WEBSITES", "patterns_count": len(host_permissions)}
        if len(host_permissions) > 1:
            return {"host_scope_label": "MULTI_DOMAIN", "patterns_count": len(host_permissions)}
        if len(host_permissions) == 1:
            return {"host_scope_label": "SINGLE_DOMAIN", "patterns_count": 1}
        return {"host_scope_label": "NONE", "patterns_count": 0}

    @staticmethod
    def _extract_network_evidence(analysis_results: Dict) -> List[Dict[str, Any]]:
        """Extract network evidence from analysis results."""
        network_evidence = []
        sast_results = analysis_results.get("javascript_analysis", {})
        if isinstance(sast_results, dict):
            for finding in sast_results.get("findings", []):
                if isinstance(finding, dict) and "network" in str(finding).lower():
                    network_evidence.append(
                        {
                            "type": "sast_finding",
                            "description": finding.get("description", ""),
                            "category": finding.get("category", ""),
                            "severity": finding.get("severity", ""),
                        }
                    )
        network_results = analysis_results.get("network_analysis", {})
        if isinstance(network_results, dict):
            for request in network_results.get("requests", []):
                if isinstance(request, dict):
                    network_evidence.append(
                        {
                            "type": "network_request",
                            "url": request.get("url", ""),
                            "method": request.get("method", ""),
                        }
                    )
        return network_evidence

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

    def _get_layer_details_prompt_template(
        self,
        sections: Dict[str, Dict[str, Any]],
        gates: Any,
        analysis_results: Dict,
        manifest: Dict,
    ) -> PromptTemplate:
        """Build the section text prompt from the assessments and the evidence."""
        prompt_text = get_prompts("layer_details_generation").get("layer_details_generation", "")
        if not prompt_text:
            raise ValueError("layer_details_generation prompt not found")

        blocks = self._section_blocks(sections, gates)
        variables = {
            "security_json": self._json_block(blocks["security"]),
            "privacy_json": self._json_block(blocks["privacy"]),
            "governance_json": self._json_block(blocks["governance"]),
            "permissions_summary_json": self._json_block(
                analysis_results.get("permissions_analysis", {})
            ),
            "host_access_summary_json": self._json_block(
                self._classify_host_access_scope(manifest)
            ),
            "sast_result_json": self._json_block(analysis_results.get("javascript_analysis", {})),
            "network_evidence_json": self._json_block(
                self._extract_network_evidence(analysis_results)
            ),
            "manifest_json": self._json_block(manifest),
        }
        return PromptTemplate(
            input_variables=list(variables),
            template=prompt_text,
            template_format="jinja2",
        ).partial(**variables)

    def generate(
        self,
        analysis_results: Dict,
        manifest: Dict,
        sections: Optional[Dict[str, Dict[str, Any]]] = None,
        gates: Optional[List[Dict[str, Any]]] = None,
    ) -> Optional[Dict]:
        """
        Write the section texts.

        Args:
            analysis_results: Dict containing results from all analyzers
            manifest: Parsed manifest.json data
            sections: ``layer_text.section_facts`` output: each section's
                assessment and findings. Without it no text is written.
            gates: The triggered gates, as ``decision_context`` gives them.

        Returns:
            {"security" | "privacy" | "governance":
                {"one_liner": str, "key_points": [str], "what_to_watch": [str]}}
            or None.
        """
        if not sections or set(sections) != set(DIMENSIONS):
            logger.info("No section assessments; not writing section texts")
            return None
        if not analysis_results:
            logger.warning("No analysis results provided for layer details generation")
            return None
        if not manifest:
            logger.warning("No manifest data provided for layer details generation")
            return None

        try:
            prompt = self._get_layer_details_prompt_template(
                sections=sections, gates=gates, analysis_results=analysis_results, manifest=manifest
            )
            response = invoke_with_fallback(
                messages=prompt.format_prompt().to_messages(),
                model_name=os.getenv("LLM_MODEL", "gpt-4o"),
                model_parameters={"temperature": 0.3, "max_tokens": 4096},
            )
            reply = JsonOutputParser().parse(
                response.content if hasattr(response, "content") else str(response)
            )
        except Exception as exc:
            logger.warning("Layer details generation failed: %s", exc)
            return None

        layer_details = self._allowlisted(reply)
        if layer_details is None:
            logger.warning("Layer details reply had the wrong shape")
            return None

        validation = self._validate_layer_details(layer_details, sections, gates, manifest)
        if not validation.ok:
            logger.info(
                "Layer details rejected (%s); using the deterministic text",
                "; ".join(validation.reasons)[:200],
            )
            return None
        logger.info("Layer details generation successful")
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
