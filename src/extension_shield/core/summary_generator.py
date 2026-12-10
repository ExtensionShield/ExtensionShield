"""
Summary Generator

Writes the executive summary for the served verdict, from the decision and the
analysis results. The model never sees the score.
"""

import os
import re
import json
import logging
from typing import Any, Dict, List, Optional, Tuple
from dotenv import load_dotenv
from langchain_core.prompts import PromptTemplate
from langchain_core.output_parsers import JsonOutputParser
from extension_shield.llm.prompts import get_prompts
from extension_shield.llm.clients.fallback import invoke_with_fallback
from extension_shield.llm.validators import validate_summary, validate_summary_not_generic
from extension_shield.core.impact_analyzer import ImpactAnalyzer
from extension_shield.utils.verdict_risk import decision_assessments, is_organization_authority

load_dotenv()
logger = logging.getLogger(__name__)


_VERDICTS = ("ALLOW", "NEEDS_REVIEW", "BLOCK")
_FINDING_LEVELS = ("violation", "concern", "note")
_MAX_FINDINGS = 12
_MAX_REASONS = 6


_AUTHORITY_KEYS = ("authority", "final_authority", "decision_authority")
# A sentence that states the score, such as the rollback path's
# "Overall score 41/100 below threshold".
_SCORE_TEXT = re.compile(r"\bscores?\b|\b\d{1,3}\s*/\s*100\b", re.IGNORECASE)


def _mapping(value: Any) -> Dict[str, Any]:
    return value if isinstance(value, dict) else {}


def without_score_text(reasons: Any) -> List[str]:
    """The reasons that are strings and do not state a score."""
    if not isinstance(reasons, (list, tuple)):
        return []
    return [r for r in reasons if isinstance(r, str) and r.strip() and not _SCORE_TEXT.search(r)]


def _string_list(value: Any) -> Optional[List[str]]:
    if not isinstance(value, list) or not all(isinstance(v, str) for v in value):
        return None
    return list(value)


def decision_context(
    governance_bundle: Optional[Dict[str, Any]], verdict: Optional[str] = None
) -> Optional[Dict[str, Any]]:
    """What the summary may see of the served decision. Never the score.

    The verdict and its reasons; the assessments and findings only when the
    decision table decided this verdict. None without a verdict, and for an
    organization's own policy decision, whose findings may disagree with it.
    """
    bundle = _mapping(governance_bundle)
    decision = _mapping(bundle.get("decision"))
    verdict = verdict or decision.get("final_verdict")
    if verdict not in _VERDICTS:
        return None
    if any(
        is_organization_authority(source.get(key))
        for source in (bundle, decision, _mapping(bundle.get("scoring_v2")))
        for key in _AUTHORITY_KEYS
    ):
        return None

    reasons = without_score_text(decision.get("final_reasons"))
    assessments = decision_assessments({"governance_bundle": bundle, "final_verdict": verdict})
    findings = []
    table = _mapping(bundle.get("decision_table"))
    if assessments and table.get("authoritative") is True:
        for row in table.get("findings") or []:
            row = _mapping(row)
            if row.get("level") in _FINDING_LEVELS and all(
                isinstance(row.get(k), str) for k in ("claim", "dimension")
            ):
                findings.append(
                    {"claim": row["claim"], "dimension": row["dimension"], "level": row["level"]}
                )
        findings.sort(key=lambda f: _FINDING_LEVELS.index(f["level"]))

    gates = []
    for gate in _mapping(bundle.get("scoring_v2")).get("gate_results") or []:
        gate = _mapping(gate)
        if gate.get("triggered") is True and isinstance(gate.get("gate_id"), str):
            gates.append(
                {
                    "gate_id": gate["gate_id"],
                    "decision": gate.get("decision"),
                    "reasons": without_score_text(gate.get("reasons")),
                }
            )

    return {
        "verdict": verdict,
        "reasons": reasons[:_MAX_REASONS],
        "assessments": assessments or [],
        "findings": findings[:_MAX_FINDINGS],
        "gates_triggered": gates,
    }


def legacy_score(governance_bundle: Optional[Dict[str, Any]]) -> Tuple[int, str]:
    """The engine score and label for the deprecated summary fields only.

    Read from the verdict step's own scoring; never shown to the model.
    """
    scoring = _mapping(_mapping(governance_bundle).get("scoring_v2"))
    score = scoring.get("overall_score")
    if type(score) is not int:
        # No score: the label errs toward caution, as before.
        return 0, "MEDIUM RISK"
    return score, SummaryGenerator._map_risk_label(scoring.get("risk_level"))


class SummaryGenerator:
    """Generates executive summaries from all analysis results."""

    @staticmethod
    def _map_risk_label(risk_level: str) -> str:
        """Map internal risk level to prompt label."""
        risk_level = (risk_level or "").lower()
        if risk_level in ("critical", "high"):
            return "HIGH RISK"
        if risk_level == "medium":
            return "MEDIUM RISK"
        return "LOW RISK"

    @staticmethod
    def _normalize_label_to_level(score_label: str) -> str:
        """Map prompt label to legacy risk level."""
        label = (score_label or "").upper()
        if label.startswith("HIGH"):
            return "high"
        if label.startswith("MEDIUM"):
            return "medium"
        return "low"

    @staticmethod
    def _json_block(value: Optional[Dict]) -> str:
        """Serialize a dict to a stable JSON block for prompt injection."""
        try:
            return json.dumps(value or {}, indent=2, sort_keys=True, ensure_ascii=True)
        except (TypeError, ValueError):
            return json.dumps(str(value), ensure_ascii=True)

    @staticmethod
    def _classify_host_access_scope(manifest: Dict) -> Dict[str, Any]:
        """
        Classify host access scope from manifest data.
        
        Returns:
            Dict with:
            - host_scope_label: "ALL_WEBSITES" | "MULTI_DOMAIN" | "SINGLE_DOMAIN" | "NONE"
            - patterns_count: Total number of host permission patterns
            - domains: Top 10 unique domains (if applicable)
            - has_all_urls: True if broad host access is present
        """
        # Broad patterns that indicate all websites access
        broad_patterns = [
            "<all_urls>",
            "*://*/*",
            "http://*/*",
            "https://*/*",
            "file:///*",
        ]
        
        # Get host permissions (MV3) or from permissions array (MV2)
        host_permissions = manifest.get("host_permissions", [])
        if not host_permissions:
            # Check permissions array for URL patterns (MV2)
            permissions = manifest.get("permissions", [])
            url_indicators = ["://", "*://", "http://", "https://", "file://", "ftp://", "<all_urls>"]
            host_permissions = [
                p for p in permissions
                if isinstance(p, str) and any(ind in p for ind in url_indicators)
            ]
        
        if not host_permissions:
            return {
                "host_scope_label": "NONE",
                "patterns_count": 0,
                "domains": [],
                "has_all_urls": False,
            }
        
        # Check for broad patterns
        has_all_urls = "<all_urls>" in host_permissions
        has_broad = any(pattern in host_permissions for pattern in broad_patterns)
        if has_broad:
            return {
                "host_scope_label": "ALL_WEBSITES",
                "patterns_count": len(host_permissions),
                "domains": [],
                "has_all_urls": has_all_urls,
            }
        
        # Extract unique domains from specific patterns
        import re
        domains = set()
        for pattern in host_permissions:
            # Extract domain from patterns like "https://*.example.com/*" or "https://example.com/*"
            match = re.search(r"(?:https?://)?(?:\*\.)?([a-zA-Z0-9][-a-zA-Z0-9]*(?:\.[a-zA-Z0-9][-a-zA-Z0-9]*)+)", pattern)
            if match:
                domains.add(match.group(1).lower())
        
        domain_count = len(domains)
        top_domains = sorted(domains)[:10]
        
        if domain_count == 0:
            # Couldn't extract domains, but has patterns - treat as multi-domain
            return {
                "host_scope_label": "MULTI_DOMAIN",
                "patterns_count": len(host_permissions),
                "domains": [],
                "has_all_urls": has_all_urls,
            }
        if domain_count == 1:
            return {
                "host_scope_label": "SINGLE_DOMAIN",
                "patterns_count": len(host_permissions),
                "domains": top_domains,
                "has_all_urls": has_all_urls,
            }
        return {
            "host_scope_label": "MULTI_DOMAIN",
            "patterns_count": len(host_permissions),
            "domains": top_domains,
            "has_all_urls": has_all_urls,
        }

    def _build_facts_pack(
        self,
        analysis_results: Dict,
        manifest: Dict,
        metadata: Optional[Dict],
        extension_id: Optional[str],
        decision: Dict[str, Any],
        host_access_summary: Dict[str, Any],
        capability_flags: Dict[str, Any],
        external_domains: Any,
        network_evidence: Any,
    ) -> Dict[str, Any]:
        """The facts the summary is written from: the served decision and the evidence."""
        metadata = metadata or {}
        manifest = manifest if isinstance(manifest, dict) else {}
        webstore = analysis_results.get("webstore_analysis") or {}
        return {
            "verdict": decision["verdict"],
            "verdict_reasons": decision.get("reasons") or [],
            "assessments": decision.get("assessments") or [],
            "findings": decision.get("findings") or [],
            "gates_triggered": decision.get("gates_triggered") or [],
            "host_access": host_access_summary,
            "manifest_permissions": {
                "permissions": manifest.get("permissions", []),
                "host_permissions": manifest.get("host_permissions", []),
                "optional_permissions": manifest.get("optional_permissions", []),
            },
            "permissions_summary": analysis_results.get("permissions_analysis") or {},
            "webstore": webstore,
            "sast": analysis_results.get("javascript_analysis") or {},
            "entropy": analysis_results.get("entropy_analysis") or {},
            "capability_flags": capability_flags,
            "external_domains": external_domains,
            "network_evidence": network_evidence,
            "extension": {
                "name": (
                    manifest.get("name")
                    or metadata.get("title")
                    or metadata.get("name")
                    or extension_id
                ),
                "version": manifest.get("version") or metadata.get("version"),
                "user_count": metadata.get("user_count") or metadata.get("users"),
                "rating": metadata.get("rating")
                or metadata.get("avg_rating")
                or (webstore.get("rating") if isinstance(webstore, dict) else None),
            },
        }

    def _get_summary_rewrite_prompt_template(
        self,
        facts_pack: Dict[str, Any],
        draft_summary: Dict[str, Any],
    ) -> Optional[PromptTemplate]:
        """Create prompt template for summary_rewrite, if available."""
        templates = get_prompts("summary_generation")
        template_str = templates.get("summary_rewrite")
        if not template_str:
            return None

        facts_pack_json = self._json_block(facts_pack)
        draft_summary_json = self._json_block(draft_summary)

        template = PromptTemplate(
            input_variables=["facts_pack_json", "draft_summary_json"],
            template=template_str,
            template_format="jinja2",
        ).partial(
            facts_pack_json=facts_pack_json,
            draft_summary_json=draft_summary_json,
        )

        return template

    def generate(
        self,
        analysis_results: Dict,
        manifest: Dict,
        metadata: Optional[Dict] = None,
        scan_id: Optional[str] = None,
        extension_id: Optional[str] = None,
        decision: Optional[Dict[str, Any]] = None,
        legacy_score: Optional[Tuple[int, str]] = None,
    ) -> Optional[Dict]:
        """
        Write the executive summary for the served verdict.

        Args:
            analysis_results: Dict containing results from all analyzers
            manifest: Parsed manifest.json data
            metadata: Extension metadata (optional)
            scan_id: Scan identifier (optional, unused)
            extension_id: Extension ID (optional)
            decision: The served decision, as ``decision_context`` returns it.
                Without a verdict no summary is written.
            legacy_score: (score, label) for the deprecated score fields only;
                never shown to the model.

        Returns:
            Dict with one_liner, why_this_score and what_to_watch, plus the legacy
            summary/key_findings/recommendations and the deprecated score fields.
            None when no summary could be written.
        """
        if not analysis_results:
            logger.warning("No analysis results provided for summary generation")
            return None

        if not manifest:
            logger.warning("No manifest data provided for summary generation")
            return None

        verdict = (decision or {}).get("verdict")
        if verdict not in _VERDICTS:
            logger.info("No served verdict; not writing an executive summary")
            return None

        score, score_label = legacy_score or (0, "MEDIUM RISK")
        reasons = without_score_text(decision.get("reasons"))
        decision = {**decision, "reasons": reasons}

        host_access_summary = self._classify_host_access_scope(manifest)
        host_scope_label = host_access_summary.get("host_scope_label", "UNKNOWN")
        impact_analyzer = ImpactAnalyzer()
        external_domains = impact_analyzer._extract_external_domains(analysis_results)
        network_evidence = ImpactAnalyzer._extract_network_evidence_from_sast(
            analysis_results.get("javascript_analysis")
        )
        capability_flags = impact_analyzer._compute_capability_flags(
            manifest=manifest,
            analysis_results=analysis_results,
            host_access_summary=host_access_summary,
            external_domains=external_domains,
            network_evidence=network_evidence,
        )

        from extension_shield.core.report_view_model import _fallback_executive_summary

        fallback = _fallback_executive_summary(
            score=score,
            score_label=score_label,
            host_scope_label=host_scope_label,
            verdict=verdict,
            reasons=reasons,
        )

        try:
            facts_pack = self._build_facts_pack(
                analysis_results=analysis_results,
                manifest=manifest,
                metadata=metadata,
                extension_id=extension_id,
                decision=decision,
                host_access_summary=host_access_summary,
                capability_flags=capability_flags,
                external_domains=external_domains,
                network_evidence=network_evidence,
            )
            draft_summary = {
                key: fallback[key] for key in ("one_liner", "why_this_score", "what_to_watch")
            }
            prompt = self._get_summary_rewrite_prompt_template(
                facts_pack=facts_pack,
                draft_summary=draft_summary,
            )
        except Exception as exc:
            logger.warning("Failed to build the summary prompt: %s", exc)
            return None
        if prompt is None:
            logger.warning("Summary prompt template not found")
            return None

        model_name = os.getenv("LLM_MODEL", "gpt-4o")
        model_parameters = {
            "temperature": 0.3,  # Slightly higher for more natural language
            "max_tokens": 4096,
        }

        try:
            messages = prompt.format_prompt().to_messages()
            response = invoke_with_fallback(
                messages=messages,
                model_name=model_name,
                model_parameters=model_parameters,
            )
            parser = JsonOutputParser()
            reply = parser.parse(
                response.content if hasattr(response, "content") else str(response)
            )
        except Exception as exc:
            # Avoid noisy stack traces in normal operation; callers can decide how to handle None.
            logger.warning("Failed to generate executive summary: %s", exc)
            return None

        # Keep only the three text fields the prompt asks for. The summary is
        # stored with the report, so any other key the model returns could be read
        # as part of the decision.
        reply = reply if isinstance(reply, dict) else {}
        one_liner = reply.get("one_liner")
        why_this_score = _string_list(reply.get("why_this_score"))
        what_to_watch = _string_list(reply.get("what_to_watch", []))
        if not isinstance(one_liner, str) or why_this_score is None or what_to_watch is None:
            logger.warning("Executive summary reply had the wrong shape")
            return None

        summary = {
            "one_liner": one_liner,
            "why_this_score": why_this_score,
            "what_to_watch": what_to_watch,
            # Legacy aliases
            "summary": one_liner,
            "key_findings": why_this_score,
            "recommendations": what_to_watch,
            # Deprecated score fields: from the verdict step's scoring, never the model.
            "score": score,
            "score_label": score_label,
            "overall_security_score": score,
            "overall_risk_level": self._normalize_label_to_level(score_label),
        }

        validation = validate_summary(
            output=summary,
            verdict=verdict,
            host_scope_label=host_scope_label,
            capability_flags=capability_flags,
        )
        if validation.ok:
            validation = validate_summary_not_generic(summary)
        if not validation.ok:
            logger.info(
                "Executive summary rejected (%s); using the deterministic summary",
                "; ".join(validation.reasons)[:200],
            )
            return fallback

        logger.info("Executive summary generated successfully")
        return summary
