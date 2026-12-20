"""Report text a model writes, after the decision.

A model is asked only for a scan of a published store listing, only once the
verdict is made, and only through this module: it is the one place that uses
the model clients. The model is told what ``decision_summary`` holds and nothing
else, so nothing a package or its listing says can reach it. What it answers is
commentary: no finding, evidence, coverage or verdict reads it.

A private upload is never narrated: nothing about it is sent to a model
provider, while it is scanned or when its report is read. A scan counts as a
store scan when both its source and its input say so; anything else, including
a state that names no source, is refused. The model clients refuse any call
made without a permit, and only ``narrate`` grants one.
"""

import logging
import os
from contextlib import contextmanager
from functools import lru_cache
from typing import Any, Callable, Dict, FrozenSet, Iterator, List, Mapping, Optional

from extension_shield.core.analyzers.permissions import load_permission_notes
from extension_shield.core.impact_analyzer import ImpactAnalyzer
from extension_shield.core.layer_details_generator import GATE_SECTION, LayerDetailsGenerator
from extension_shield.core.layer_text import section_facts
from extension_shield.core.prompt_helpers import classify_host_access_scope
from extension_shield.core.summary_generator import SummaryGenerator, decision_context
from extension_shield.llm.clients.fallback import LLMFallbackError, invoke_with_fallback
from extension_shield.llm.clients.permit import permit_model_calls
from extension_shield.utils.extension import is_chrome_extension_id, is_chrome_extension_store_url
from extension_shield.utils.log_safety import describe

logger = logging.getLogger(__name__)

STORE_SCAN = "webstore"
UPLOAD_SCAN = "upload"

VERDICTS = ("ALLOW", "NEEDS_REVIEW", "BLOCK")
GATE_DECISIONS = ("ALLOW", "WARN", "BLOCK")
HOST_ACCESS = ("NONE", "SINGLE_DOMAIN", "MULTI_DOMAIN", "ALL_WEBSITES")
# The report texts a model may write. Each is None when it wrote none.
TEXTS = ("executive_summary", "layer_details")


def model_calls_allowed(state: Mapping[str, Any]) -> bool:
    """Whether this scan may use a model."""
    path = state.get("chrome_extension_path")
    return (
        state.get("scan_source") == STORE_SCAN
        and isinstance(path, str)
        and (is_chrome_extension_store_url(path) or is_chrome_extension_id(path))
    )


@contextmanager
def model_calls(state: Mapping[str, Any]) -> Iterator[bool]:
    """Permit model calls inside the block when the scan allows them."""
    if not model_calls_allowed(state):
        yield False
        return
    with permit_model_calls():
        yield True


@lru_cache(maxsize=1)
def _known_permissions() -> FrozenSet[str]:
    return frozenset(load_permission_notes())


def _claim_name(claim: str) -> str:
    """A claim without the rule it came from: "rulepack.review:ID" is "rulepack.review"."""
    return claim.split(":", 1)[0] if claim.startswith("rulepack.") else claim


def _told_sections(sections: Mapping[str, Mapping[str, Any]]) -> Dict[str, Dict[str, Any]]:
    """Each section's level, coverage and findings. A claim found twice is told once."""
    told: Dict[str, Dict[str, Any]] = {}
    for dimension, section in sections.items():
        findings: List[Dict[str, str]] = []
        for finding in section["findings"]:
            row = {
                "claim": _claim_name(finding["claim"]),
                "level": finding["level"],
                "text": finding["text"],
            }
            if row not in findings:
                findings.append(row)
        told[dimension] = {
            "level": section["level"],
            "coverage": section["coverage"],
            "findings": findings,
        }
    return told


def _told_gates(context: Mapping[str, Any]) -> List[Dict[str, str]]:
    """The triggered gates this code names, each with its decision."""
    gates: List[Dict[str, str]] = []
    for gate in context.get("gates_triggered") or []:
        if not isinstance(gate, Mapping):
            continue
        row = {"gate_id": gate.get("gate_id"), "decision": gate.get("decision")}
        if (
            isinstance(row["gate_id"], str)
            and row["gate_id"] in GATE_SECTION
            and row["decision"] in GATE_DECISIONS
            and row not in gates
        ):
            gates.append(row)
    return gates


def _told_permissions(manifest: Mapping[str, Any]) -> List[str]:
    """The declared permissions that Chrome defines, in the order declared."""
    declared = manifest.get("permissions")
    known = _known_permissions()
    permissions: List[str] = []
    for permission in declared if isinstance(declared, list) else []:
        if isinstance(permission, str) and permission in known and permission not in permissions:
            permissions.append(permission)
    return permissions


def decision_summary(
    context: Optional[Mapping[str, Any]],
    manifest: Optional[Mapping[str, Any]],
    analysis_results: Optional[Mapping[str, Any]],
) -> Optional[Dict[str, Any]]:
    """What a model is told about a scan: the decision, in the scanner's own words.

    ``context`` is the served decision as ``summary_generator.decision_context``
    gives it. Every string in the result comes from a list this code owns: the
    verdict, each section's level and coverage, claim and gate names with the
    scanner's sentence for each claim, the permission names Chrome defines, the
    host access label and capability names. Nothing the package or its listing
    wrote is in it: no name, description, code, file path, URL, host pattern or
    free-text reason. None unless the decision table decided the verdict.
    """
    if not isinstance(context, Mapping) or context.get("verdict") not in VERDICTS:
        return None
    sections = section_facts(dict(context))
    if sections is None:
        return None
    manifest = dict(manifest) if isinstance(manifest, Mapping) else {}
    analysis_results = dict(analysis_results) if isinstance(analysis_results, Mapping) else {}

    host_access = classify_host_access_scope(manifest)
    label = host_access.get("host_scope_label")
    flags = ImpactAnalyzer().capability_flags(manifest, analysis_results, host_access)
    return {
        "verdict": context["verdict"],
        "sections": _told_sections(sections),
        "gates_triggered": _told_gates(context),
        "permissions": _told_permissions(manifest),
        "host_access": label if label in HOST_ACCESS else "NONE",
        # Names of the capability flags that hold for this extension.
        "capabilities": sorted(name for name, held in flags.items() if held is True),
    }


def _ask(messages: Any) -> Any:
    """One model call. The clients refuse it unless the caller holds a permit."""
    return invoke_with_fallback(
        messages=messages,
        model_name=os.getenv("LLM_MODEL", "gpt-4o"),
        model_parameters={"temperature": 0.3, "max_tokens": 4096},
    )


def _attempt(what: str, make: Callable[[], Optional[Dict[str, Any]]]) -> Optional[Dict[str, Any]]:
    """What ``make`` returns, or None when it fails. Narration never fails a scan."""
    try:
        return make()
    except LLMFallbackError as exc:
        logger.warning("No model answered for the %s; the report keeps its own text: %s", what, describe(exc))
    except Exception as exc:
        logger.warning("The %s failed; the report keeps its own text: %s", what, describe(exc))
    return None


def narrate(state: Mapping[str, Any]) -> Dict[str, Any]:
    """The report texts a model wrote for a decided scan, and the verdict they explain.

    Call it after the decision: it reads the verdict from the scan's state. A
    scan that may not use a model, or has no decision to explain, gets no text
    and no model is asked. Each text is None when the model wrote none the
    report can show.
    """
    told: Dict[str, Any] = {"verdict": None, **{name: None for name in TEXTS}}
    if not model_calls_allowed(state):
        return told
    summary = _attempt(
        "decision summary",
        lambda: decision_summary(
            decision_context(state.get("governance_bundle"), state.get("governance_verdict")),
            state.get("manifest_data"),
            state.get("analysis_results"),
        ),
    )
    if summary is None:
        logger.info("No decision to explain; no model is asked")
        return told
    told["verdict"] = summary["verdict"]
    with model_calls(state):
        told["executive_summary"] = _attempt(
            "executive summary", lambda: SummaryGenerator().generate(summary, _ask)
        )
        told["layer_details"] = _attempt(
            "section text", lambda: LayerDetailsGenerator().generate(summary, _ask)
        )
    return told
