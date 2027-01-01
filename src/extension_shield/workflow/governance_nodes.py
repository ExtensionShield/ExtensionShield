"""
Governance Workflow Nodes

This module contains the node functions for the governance decisioning pipeline.
These nodes integrate with the existing extension analysis workflow to produce
governance decisions (ALLOW/BLOCK/NEEDS_REVIEW).

3-Layer Scoring Architecture:
    Layer 0: Signal Extraction - SignalPackBuilder normalizes tool outputs
    Layer 1: Risk Scoring - Deterministic scoring from SignalPack
    Layer 2: Decision - Rules engine evaluates signals → verdict
"""

import logging
from pathlib import Path
from typing import Optional

from extension_shield.governance import (
    FactsBuilder,
    SignalExtractor,
    EvidenceIndexBuilder,
    StoreListingExtractor,
    ContextBuilder,
    RulesEngine,
    ReportGenerator,
    link_evidence_to_signals,
    get_context_for_rules_engine,
    SignalPackBuilder,
    StoreListing,
)
from extension_shield.core.analyzers import trial_run
from extension_shield.core.analyzers.sast import semgrep_version_seen
from extension_shield.governance import evidence_record
from extension_shield.scoring.coverage import evaluate_coverage
from extension_shield.scoring.gates import HardGates
from extension_shield.scoring import decision_table
from extension_shield.scoring.shadow import evaluate_shadow
from extension_shield.scoring.stored_block import scoring_block
from extension_shield.governance.decision_refresh import DECISION_VERSION
from extension_shield.workflow.node_types import NARRATION_NODE, Step
from extension_shield.utils.log_safety import kind


logger = logging.getLogger(__name__)

# Governance node type constant
GOVERNANCE_NODE = "governance_node"


def governance_node(state: dict) -> Step:
    """
    Node that runs the governance decisioning pipeline.

    Uses the 3-Layer Scoring Architecture:
    - Layer 0: Signal Extraction (SignalPackBuilder)
    - Layer 1: Risk Scoring (from SignalPack)
    - Layer 2: Decision (Rules Engine)

    Also executes legacy Stages 2-8 for compatibility:
    - Stage 2: Facts Builder
    - Stage 3: Evidence Index Builder
    - Stage 4: Signal Extractor
    - Stage 5: Store Listing Extractor
    - Stage 6: Context Builder
    - Stage 7: Rules Engine
    - Stage 8: Report Generator

    Args:
        state: The current workflow state

    Returns:
        Step with governance results
    """
    logger.info("Starting governance decisioning pipeline (3-Layer Architecture)")

    scan_id = state.get("workflow_id", "unknown")
    manifest_data = state.get("manifest_data", {})
    analysis_results = state.get("analysis_results", {})
    extension_metadata = state.get("extension_metadata", {})
    extracted_files = state.get("extracted_files", [])
    chrome_extension_path = state.get("chrome_extension_path", "")
    extension_id = _extract_extension_id(chrome_extension_path)
    if extension_id is None:
        # API upload scans use the workflow ID as their persisted report identity.
        extension_id = scan_id

    try:
        # =====================================================================
        # LAYER 0: Signal Extraction (NEW 3-Layer Architecture)
        # =====================================================================
        logger.info("Layer 0: Building SignalPack from tool outputs...")
        signal_pack_builder = SignalPackBuilder()
        signal_pack = signal_pack_builder.build(
            scan_id=scan_id,
            analysis_results=analysis_results or {},
            metadata=extension_metadata or {},
            manifest=manifest_data or {},
            extension_id=extension_id,
        )
        signal_pack_dict = signal_pack.model_dump(mode="json")

        logger.info(
            "Layer 0 complete: %d evidence items, SAST=%d findings",
            len(signal_pack.evidence),
            len(signal_pack.sast.deduped_findings),
        )

        # Hard gates and coverage read only the signal pack and the manifest;
        # the decision table reads them directly. No score is computed (the
        # weighted-score engine was removed).
        manifest_for_gates = manifest_data if manifest_data else None
        evaluated_gates = HardGates().evaluate_all(signal_pack, manifest_for_gates)
        coverage = evaluate_coverage(signal_pack)

        # =====================================================================
        # LEGACY STAGES 2-4 (for backward compatibility)
        # =====================================================================

        # Stage 2: Build Facts
        logger.info("Stage 2: Building facts...")
        facts_builder = FactsBuilder(scan_id=scan_id)
        facts = facts_builder.build(
            manifest_data=manifest_data or {},
            analysis_results=analysis_results or {},
            extracted_files=extracted_files or [],
            extension_id=extension_id,
            metadata=extension_metadata,
            # The subject is the bytes intake named; a state without an intake
            # record falls back to the hash read with the package's identity.
            artifact_hash=(state.get("intake") or {}).get("subject_id")
            or (state.get("artifact_identity") or {}).get("artifact_id"),
            package_notes=_with_trial_notes(state.get("package_notes"), analysis_results),
        )
        facts_dict = facts.model_dump(mode="json")

        # Stage 3: Build Evidence Index
        logger.info("Stage 3: Building evidence index...")
        evidence_builder = EvidenceIndexBuilder()
        evidence_index = evidence_builder.build(facts)
        evidence_dict = evidence_index.model_dump(mode="json")

        # Stage 4: Extract Signals (ALWAYS run both extractors, merge results)
        logger.info("Stage 4: Extracting signals...")
        signal_extractor = SignalExtractor()

        # ALWAYS call legacy SignalExtractor.extract() - don't lose existing signals
        legacy_signals = signal_extractor.extract(facts)
        legacy_signals_list = legacy_signals.signals

        # Also extract from SignalPack for new signal types
        signalpack_signals = signal_extractor.extract_from_signal_pack(signal_pack)
        signalpack_signals_list = signalpack_signals.signals

        # Merge signals: combine both, dedupe by type
        seen_signal_types = set()
        merged_signals = []

        # Prefer SignalPack signals (newer, more detailed)
        for sig in signalpack_signals_list:
            if sig.type not in seen_signal_types:
                merged_signals.append(sig)
                seen_signal_types.add(sig.type)

        # Add legacy signals that weren't in SignalPack
        for sig in legacy_signals_list:
            if sig.type not in seen_signal_types:
                merged_signals.append(sig)
                seen_signal_types.add(sig.type)

        # Create merged signals object
        from extension_shield.governance import Signals

        signals = Signals(scan_id=scan_id, signals=merged_signals)
        signals_dict = signals.model_dump(mode="json")

        # Link evidence from legacy evidence index
        signals_dict = link_evidence_to_signals(evidence_index, signals_dict, facts)

        logger.info(
            "Signal extraction: %d from SignalPack, %d from Facts, %d merged",
            len(signalpack_signals_list),
            len(legacy_signals_list),
            len(merged_signals),
        )

        # Stage 5: Extract Store Listing. A store scan the metadata step left
        # without a listing was looked up by the step before this one; this
        # step reads the scan state and reaches nothing outside the scan.
        logger.info("Stage 5: Extracting store listing...")
        store_extractor = StoreListingExtractor()

        # Determine if this is a local upload or CWS extension
        is_local = not chrome_extension_path.startswith("https://chromewebstore")

        if is_local:
            store_listing = store_extractor.create_local_upload_listing()
        elif extension_metadata:
            store_listing = store_extractor.extract_from_metadata(
                extension_metadata, store_url=chrome_extension_path
            )
        else:
            store_listing = _looked_up_listing(state, store_extractor)

        store_listing_dict = store_listing.model_dump(mode="json")

        # Stage 6: Build Context
        logger.info("Stage 6: Building governance context...")
        context_builder = ContextBuilder()
        context = context_builder.build(facts)
        context_dict = get_context_for_rules_engine(context)

        # Stage 7: Run Rules Engine
        logger.info("Stage 7: Evaluating rules...")
        rulepacks_dir = Path(__file__).parent.parent / "governance" / "rulepacks"
        rulepacks, rulepack_load_errors = RulesEngine.load_rulepacks_with_report(str(rulepacks_dir))
        if rulepack_load_errors:
            logger.warning("Rulepack load errors (failing closed): %d", len(rulepack_load_errors))
        rules_engine = RulesEngine(rulepacks, load_errors=rulepack_load_errors)

        rule_results = rules_engine.evaluate(
            scan_id=scan_id,
            facts=facts_dict,
            signals=signals_dict.get("signals", []),
            store_listing=store_listing_dict,
            context=context_dict,
        )
        rule_results_dict = rule_results.model_dump(mode="json")

        # Stage 8: Generate Report
        logger.info("Stage 8: Generating governance report...")
        report_generator = ReportGenerator()
        report = report_generator.generate(
            scan_id=scan_id,
            rule_results=rule_results,
            facts=facts,
            signals=signals,
            evidence_index=evidence_index,
            store_listing=store_listing,
            context=context,
        )
        report_dict = report.model_dump(mode="json")

        logger.info(
            "Governance pipeline complete: verdict=%s, rules_triggered=%d/%d",
            report.decision.verdict,
            report.rules_triggered,
            report.total_rules_evaluated,
        )

        # =====================================================================
        # SINGLE DECISION AUTHORITY (final verdict)
        # =====================================================================
        gate_results = evaluated_gates or []

        # The decision table (ADR 0006) reads the same gate results, rule results
        # and code findings, and decides the verdict. A failure here fails the
        # scan: there is no verdict without it.
        table_inputs = {
            "extension_id": signal_pack.extension_id or "",
            "gate_results": gate_results,
            "rule_results": rule_results.rule_results,
            "sast_findings": signal_pack.sast.deduped_findings,
            "subject_id": facts.artifact_hash,
            "coverage_gaps": list(coverage.gaps),
            "analyzed": coverage.analyzed,
        }
        table_result = decision_table.evaluate(**table_inputs)
        table_decision, table_findings, table_observations = table_result
        table_summary = decision_table.summarize(
            table_decision,
            table_findings,
            table_observations,
            rule_results=rule_results.rule_results,
        )
        final_decision = table_decision
        final_verdict = final_decision.verdict.value
        # Practice mode: what the other models would decide on this evidence.
        # Stored beside the scan record; never part of the report.
        shadow_decisions = evaluate_shadow(
            extension_id=signal_pack.extension_id or "",
            coverage=coverage,
            live_decision=final_decision,
            table_summary=table_summary,
            gate_results=gate_results,
            rule_results=rule_results.rule_results,
            sast_findings=signal_pack.sast.deduped_findings,
            subject_id=facts.artifact_hash,
        )
        logger.info(
            "Final verdict (authority=%s): %s",
            final_decision.authority,
            final_verdict,
        )

        # Compile governance bundle (includes the Layer 0 SignalPack)
        governance_bundle = {
            # Layer 0: Signal Pack (new 3-layer architecture)
            "signal_pack": signal_pack_dict,
            # The served decision copies, the verdict's risk level, coverage and
            # gate results. No score (stored_block.py).
            "scoring_v2": scoring_block(
                verdict=final_verdict,
                reasons=list(final_decision.reasons),
                authority=final_decision.authority,
                coverage=coverage,
                gate_results=gate_results,
            ),
            # Legacy stages
            "facts": facts_dict,
            "evidence_index": evidence_dict,
            "signals": signals_dict,
            "store_listing": store_listing_dict,
            "context": context_dict,
            "rule_results": rule_results_dict,
            "report": report_dict,
            # Decision (the decision authority's verdict, plus rules-engine detail)
            "decision": {
                # FINAL verdict from the single Decision Authority (authoritative)
                "final_verdict": final_verdict,
                "final_authority": final_decision.authority,
                "final_reasons": final_decision.reasons,
                "insufficient_data": final_decision.insufficient_data,
                # Version stamp so a stored verdict can be detected as stale and
                # refreshed on read after decision-logic changes (see
                # governance/decision_refresh.py + api/payload_helpers.py).
                "decision_version": DECISION_VERSION,
                # The table row that decided, its policy and the three assessments
                # it read (ADR 0006).
                **decision_table.decision_fields(table_summary),
                # From rules engine (detail/audit)
                "verdict": report.decision.verdict,
                "rationale": report.decision.rationale,
                "action_required": report.decision.action_required,
            },
        }
        # The decision table's findings, assessments, deciding row and policy
        # version (ADR 0006), marked as the one that produced the verdict.
        governance_bundle["decision_table"] = decision_table.stored_record(
            table_summary, authoritative=True
        )

        return Step(
            goto=NARRATION_NODE,
            update={
                "governance_bundle": governance_bundle,
                "governance_verdict": final_verdict,
                "governance_report": report_dict,
                "shadow_decisions": shadow_decisions,
                # Written after the decision and read by nothing that decides.
                # The scan's last step adds the subject and the runs and seals it.
                "evidence_record": _decision_part_of_the_record(
                    scan_id, table_inputs, table_result, signal_pack
                ),
            },
        )

    except Exception as exc:
        logger.exception("Governance pipeline failed: %s", kind(exc))

        # Return partial results on error
        return Step(
            goto=NARRATION_NODE,
            update={
                "governance_bundle": None,
                "governance_verdict": "ERROR",
                "governance_error": str(exc),
            },
        )


def _with_trial_notes(package_notes: Optional[list], analysis_results: Optional[dict]):
    """The notes of the manifest step, and after them those of the data-flow rules on trial.

    Where the manifest step recorded no notes at all, none are added: the record then says
    that the package's notes are not known.
    """
    more = trial_run.notes((analysis_results or {}).get("javascript_analysis"))
    return package_notes + more if more and isinstance(package_notes, list) else package_notes


def _looked_up_listing(state: dict, extractor: StoreListingExtractor) -> StoreListing:
    """The listing the lookup step read; one that could not be read when there is none."""
    found = state.get("listing_lookup")
    if not found:
        return extractor.create_unread_listing()
    return StoreListing.model_validate(found)


def _decision_part_of_the_record(
    scan_id, table_inputs, table_result, signal_pack
) -> Optional[dict]:
    """What the decision table was called with and what it returned, for the evidence record.

    The very arguments and result of the call that decided. A failure here
    leaves the scan without a record and changes nothing else.
    """
    if not evidence_record.writer_enabled():
        return None
    try:
        sast = signal_pack.sast
        return evidence_record.decided(
            scan_id=scan_id,
            given=table_inputs,
            result=table_result,
            # The values the coverage gaps were worked out from.
            coverage_basis={
                "files_scanned": sast.files_scanned,
                "code_files": sast.code_files,
                "unanalyzed_files": sast.unanalyzed_files,
                "coverage_state": sast.coverage_state,
                "coverage_version": sast.coverage_version,
                "scan_error": bool(sast.scan_error),
                "code_matches": len(sast.deduped_findings),
                "network_analysis": bool(signal_pack.network.enabled),
            },
            semgrep_version=semgrep_version_seen(),
        )
    except Exception:
        logger.warning("The evidence record could not be written", exc_info=True)
        return None


def _extract_extension_id(url: str) -> Optional[str]:
    """Extract extension ID from Chrome Web Store URL. Returns only if it matches ^[a-z]{32}$."""
    import re
    from extension_shield.utils.extension import is_chrome_extension_id

    if not url:
        return None
    match = re.search(r"/detail/(?:[^/]+/)?([a-z]{32})", url)
    candidate = match.group(1) if match else None
    return candidate if candidate and is_chrome_extension_id(candidate) else None
