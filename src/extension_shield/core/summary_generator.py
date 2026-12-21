"""The executive summary shown on a report.

Writes the executive summary for the served verdict from the decision summary
(``narration.decision_summary``). The model never sees the score, the package
or its listing.
"""

import re
import logging
from typing import Any, Callable, Dict, List, Optional

from extension_shield.core.prompt_helpers import json_block
from langchain_core.prompts import PromptTemplate
from langchain_core.output_parsers import JsonOutputParser
from extension_shield.llm.prompts import get_prompts
from extension_shield.llm.validators import validate_summary, validate_summary_not_generic
from extension_shield.utils.verdict_risk import decision_assessments, is_organization_authority
from extension_shield.utils.log_safety import describe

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
    """What the report's own text may see of the served decision. Never the score.

    The verdict and its reasons; the assessments and findings only when the
    decision table decided this verdict. None without a verdict, and for an
    organization's own policy decision, whose findings may disagree with it.
    A model is shown less: ``narration.decision_summary`` leaves the reasons out.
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


class SummaryGenerator:
    """Writes the executive summary from the decision summary."""

    @staticmethod
    def _prompt(summary: Dict[str, Any], draft: Dict[str, Any]) -> Optional[PromptTemplate]:
        """The summary_rewrite prompt for this decision, if the template is there."""
        template = get_prompts("summary_generation").get("summary_rewrite")
        if not template:
            return None
        return PromptTemplate(
            input_variables=["decision_json", "draft_summary_json"],
            template=template,
            template_format="jinja2",
        ).partial(decision_json=json_block(summary), draft_summary_json=json_block(draft))

    def generate(
        self, summary: Optional[Dict[str, Any]], ask: Callable[[Any], Any]
    ) -> Optional[Dict]:
        """
        Write the executive summary for the served verdict.

        Args:
            summary: The decision, as ``narration.decision_summary`` gives it.
                The model is sent this and the scanner's own draft, nothing else.
                Without a verdict no summary is written.
            ask: Sends the prompt's messages to a model and returns its reply.

        Returns:
            Dict with one_liner, why_this_score and what_to_watch, plus the legacy
            summary/key_findings/recommendations. No score fields.
            None when the model gave no text the report can show; the report
            then keeps its own.
        """
        verdict = (summary or {}).get("verdict")
        if verdict not in _VERDICTS:
            logger.info("No served verdict; not writing an executive summary")
            return None

        from extension_shield.core.report_view_model import _fallback_executive_summary

        host_scope_label = summary.get("host_access", "UNKNOWN")
        # The scanner's own text for this verdict, without the decision's reasons.
        fallback = _fallback_executive_summary(host_scope_label=host_scope_label, verdict=verdict)
        draft = {key: fallback[key] for key in ("one_liner", "why_this_score", "what_to_watch")}
        try:
            prompt = self._prompt(summary, draft)
        except Exception as exc:
            logger.warning("Failed to build the summary prompt: %s", describe(exc))
            return None
        if prompt is None:
            logger.warning("Summary prompt template not found")
            return None

        try:
            response = ask(prompt.format_prompt().to_messages())
            reply = JsonOutputParser().parse(
                response.content if hasattr(response, "content") else str(response)
            )
        except Exception as exc:
            # Avoid noisy stack traces in normal operation; callers can decide how to handle None.
            logger.warning("Failed to generate executive summary: %s", describe(exc))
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

        text = {
            "one_liner": one_liner,
            "why_this_score": why_this_score,
            "what_to_watch": what_to_watch,
            # Legacy aliases
            "summary": one_liner,
            "key_findings": why_this_score,
            "recommendations": what_to_watch,
        }

        validation = validate_summary(
            output=text,
            verdict=verdict,
            host_scope_label=host_scope_label,
            capability_flags={name: True for name in summary.get("capabilities") or []},
        )
        if validation.ok:
            validation = validate_summary_not_generic(text)
        if not validation.ok:
            logger.info(
                "Executive summary rejected (%d reasons); the report keeps its own",
                len(validation.reasons),
            )
            return None

        logger.info("Executive summary written")
        return text
