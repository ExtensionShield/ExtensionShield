"""
Helper utilities that keep FastAPI endpoints lean by handling legacy payload upgrades,
report view model construction, and logging the shape of scan results.
"""

import json
import logging
import math
import re
from typing import Any, Dict, Optional

from extension_shield.api.provider_replay import (
    PROVIDER_REVIEW_REASON,
    ProviderReplay,
    project_virustotal_analysis,
    verify_provider_replay,
)
from extension_shield.core.report_view_model import (
    build_consumer_insights,
    build_report_view_model,
    reconcile_cached_report_decision,
)
from extension_shield.governance.tool_adapters import SignalPackBuilder
from extension_shield.scoring.engine import ScoringEngine
from extension_shield.governance.decision_refresh import (
    replay_final_decision,
    valid_confidence,
    valid_score,
)
from extension_shield.utils.verdict_risk import (
    coherent_risk_level,
    is_organization_authority,
    resolve_authoritative_decision,
)

logger = logging.getLogger(__name__)


def build_publisher_disclosures(
    metadata: Optional[Dict[str, Any]],
    governance_bundle: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    """Build publisher_disclosures from CWS metadata for the extension card."""
    meta = metadata if isinstance(metadata, dict) else {}
    store_listing = {}
    if governance_bundle and isinstance(governance_bundle.get("store_listing"), dict):
        store_listing = governance_bundle["store_listing"]

    trader = meta.get("trader_status")
    if trader in ("TRADER", "NON_TRADER"):
        trader_status = trader
    else:
        trader_status = "UNKNOWN"

    privacy_policy_url = store_listing.get("privacy_policy_url")
    if not privacy_policy_url and meta.get("privacy_policy"):
        text = meta["privacy_policy"]
        if isinstance(text, str):
            urls = re.findall(r"https?://[^\s<>\"']+", text)
            for u in urls:
                if "privacy" in u.lower() or "policy" in u.lower() or "legal" in u.lower():
                    privacy_policy_url = u.rstrip(".,)")
                    break
            if not privacy_policy_url and urls:
                privacy_policy_url = urls[0].rstrip(".,)")

    user_count = meta.get("user_count")
    if user_count is not None and not isinstance(user_count, int):
        try:
            user_count = int(user_count) if user_count is not None else None
        except (TypeError, ValueError):
            user_count = None

    rating_value = meta.get("rating")
    if rating_value is not None and not isinstance(rating_value, (int, float)):
        try:
            rating_value = float(rating_value) if rating_value is not None else None
        except (TypeError, ValueError):
            rating_value = None

    rating_count = meta.get("ratings_count") or meta.get("rating_count")
    if rating_count is not None and not isinstance(rating_count, int):
        try:
            rating_count = int(rating_count) if rating_count is not None else None
        except (TypeError, ValueError):
            rating_count = None

    return {
        "trader_status": trader_status,
        "developer_website_url": meta.get("developer_website") or None,
        "support_email": meta.get("developer_email") or None,
        "privacy_policy_url": privacy_policy_url or None,
        "user_count": user_count,
        "rating_value": float(rating_value) if rating_value is not None else None,
        "rating_count": rating_count,
        "last_updated_iso": meta.get("last_updated") or None,
    }


def governance_verdict_from_payload(payload: Optional[Dict[str, Any]]) -> Optional[str]:
    """Read the governance result using the shared decision-source precedence."""
    decision = resolve_authoritative_decision(payload, include_scoring=False)
    return decision.verdict if decision else None


def sync_governance_decision_fields(payload: Dict[str, Any]) -> None:
    """Project the selected governance decision to the served compatibility fields."""
    decision = resolve_authoritative_decision(payload, include_scoring=False)
    if decision is None:
        return

    payload.update(
        final_verdict=decision.verdict,
        governance_verdict=decision.verdict,
        final_authority=decision.authority,
        decision_authority=decision.authority,
        final_reasons=list(decision.reasons),
    )
    summary = payload.get("summary")
    if isinstance(summary, dict):
        for key in (
            "final_verdict",
            "governance_verdict",
            "final_authority",
            "decision_authority",
            "final_reasons",
        ):
            if key in summary:
                summary[key] = payload[key]


def build_report_view_model_safe(
    manifest: Dict[str, Any],
    analysis_results: Dict[str, Any],
    metadata: Optional[Dict[str, Any]],
    extension_id: str,
    scan_id: str,
    skip_llm: bool = False,
    decision_payload: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Safely build the report view model, returning an empty dict on failure."""
    decision = resolve_authoritative_decision(decision_payload, include_scoring=False)
    try:
        return build_report_view_model(
            manifest=manifest,
            analysis_results=analysis_results,
            metadata=metadata,
            extension_id=extension_id,
            scan_id=scan_id,
            skip_llm=skip_llm,
            governance_verdict=decision.verdict if decision else None,
            governance_authority=decision.authority if decision else None,
        )
    except Exception as exc:
        logger.warning("Failed to build report_view_model, using empty dict: %s", exc)
        return {}


def _summary_dict(payload: Dict[str, Any]) -> Dict[str, Any]:
    summary = payload.get("summary")
    if isinstance(summary, str):
        try:
            summary = json.loads(summary)
        except ValueError:
            return {}
    return summary if isinstance(summary, dict) else {}


def contains_scoped_decision(payload: Dict[str, Any]) -> bool:
    """Identify historical policy-bearing blobs before inspecting or serving copy."""
    pending = [payload, _summary_dict(payload)]
    seen = set()
    while pending:
        value = pending.pop()
        if id(value) in seen:
            continue
        seen.add(id(value))
        if isinstance(value, dict):
            for key, child in value.items():
                if key in ("authority", "final_authority", "decision_authority"):
                    if is_organization_authority(child):
                        return True
                if key in ("organization_decision", "org_policy") and child:
                    return True
                if isinstance(child, (dict, list)):
                    pending.append(child)
        elif isinstance(value, list):
            pending.extend(item for item in value if isinstance(item, (dict, list)))
    return False


def replay_scan_decision(
    payload: dict,
    *,
    scoped: bool = False,
    preserve_incomplete: bool = False,
    rebuild_provider: bool = True,
    scan_id: str = "recompute",
) -> tuple[dict, dict, ProviderReplay]:
    """Read persisted copies once for both ordinary and scope-redacted views."""
    summary = _summary_dict(payload)
    sources = (payload, summary)
    copies = [source.get("governance_bundle") for source in sources]
    bundles = [bundle for bundle in copies if isinstance(bundle, dict)]
    if len(bundles) == 2 and bundles[0] == bundles[1]:
        bundles.pop()
    flat = [
        source["scoring_v2"] for source in sources if isinstance(source.get("scoring_v2"), dict)
    ]
    coverage_fallbacks = tuple(
        scoring
        for scoring in flat
        if not scoped or not contains_scoped_decision({"scoring_v2": scoring})
    )
    evidence = []
    for bundle in bundles:
        if not scoped:
            evidence.append(bundle)
            continue
        safe = dict(bundle)
        for field in ("facts", "context", "signals", "store_listing", "scoring_v2"):
            if contains_scoped_decision({field: safe.get(field)}):
                removed = safe.pop(field)
                if field == "scoring_v2" and isinstance(removed, dict):
                    flat.append(removed)
        evidence.append(safe)

    malformed_copy = any(copy is not None and not isinstance(copy, dict) for copy in copies)
    qualified = malformed_copy or (
        preserve_incomplete and any(has_incomplete_decision_replay(source) for source in sources)
    )
    provider = verify_provider_replay(
        sources, evidence, coverage_fallbacks, rebuild=rebuild_provider and not (scoped or qualified)
    )
    provider_reason = provider.reason
    if preserve_incomplete and any(
        isinstance(bundle.get("decision"), dict)
        and bundle["decision"].get("replay_status") == "incomplete"
        and isinstance(bundle["decision"].get("final_reasons"), list)
        and PROVIDER_REVIEW_REASON in bundle["decision"]["final_reasons"]
        for bundle in bundles
    ):
        provider_reason = PROVIDER_REVIEW_REASON
    if provider.rebuilt_bundle is not None:
        evidence = [provider.rebuilt_bundle]
        coverage_fallbacks = (provider.rebuilt_bundle["scoring_v2"],)
        flat = list(coverage_fallbacks)
    legacy_block_authorities = frozenset(
        legacy.authority
        for source in sources
        if (
            legacy := resolve_authoritative_decision(
                {**source, "summary": None}, include_scoring=not scoped
            )
        )
        and legacy.verdict == "BLOCK"
        and (
            not scoped
            or legacy.authority in ("baseline_governance", "hard_gate", "score_threshold")
        )
    )
    decision = replay_final_decision(
        tuple(evidence),
        legacy_scoring=tuple(flat),
        coverage_fallbacks=coverage_fallbacks,
        qualified=qualified,
        provider_review_reason=provider_reason,
        legacy_block_authorities=legacy_block_authorities,
        scan_id=scan_id,
    )
    bundle = provider.rebuilt_bundle or (dict(bundles[0]) if bundles else {})
    if scoped and not isinstance(bundle.get("scoring_v2"), dict) and flat:
        bundle["scoring_v2"] = flat[0]
    return decision, bundle, provider


def project_scoped_scan_result(payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Build a public baseline view without copying policy prose."""
    if not contains_scoped_decision(payload):
        return None
    decision, bundle, _ = replay_scan_decision(payload, scoped=True, preserve_incomplete=True)
    provider_qualified = PROVIDER_REVIEW_REASON in decision["final_reasons"]
    message = {
        "BLOCK": "The baseline security decision blocks this extension.",
        "NEEDS_REVIEW": "The baseline security decision requires manual review.",
        "ALLOW": "The persisted baseline security checks passed.",
    }[decision["final_verdict"]]
    decision["final_reasons"] = [message]
    if "replay_status" in decision:
        decision["final_reasons"].append("Stored baseline evidence was incomplete or inconsistent.")
    if provider_qualified:
        decision["final_reasons"].append(PROVIDER_REVIEW_REASON)

    raw_scoring = bundle.get("scoring_v2")
    if not isinstance(raw_scoring, dict):
        raw_scoring = {}
    scoring = {
        field: raw_scoring[field]
        for field in ("overall_score", "security_score", "privacy_score", "governance_score")
        if valid_score(raw_scoring.get(field))
    }
    if valid_confidence(raw_scoring.get("overall_confidence")):
        scoring["overall_confidence"] = raw_scoring["overall_confidence"]
    view = {
        key: payload[key]
        for key in (
            "extension_id",
            "extension_name",
            "slug",
            "url",
            "timestamp",
            "status",
            "visibility",
            "source",
        )
        if isinstance(payload.get(key), str)
    }
    score = scoring.get("overall_score")
    report = {"scorecard": {"score": score, "score_label": "MEDIUM RISK"}, "consumer_insights": {}}
    reconcile_cached_report_decision(report, decision["final_verdict"], decision["final_authority"])
    view.update(
        governance_bundle={"decision": decision, "scoring_v2": scoring},
        scoring_v2=scoring,
        overall_security_score=score,
        overall_risk=coherent_risk_level(decision["final_verdict"], "unknown"),
        risk_and_signals={
            "risk": score,
            "signals": {
                key: scoring[field]
                for key, field in (
                    ("security", "security_score"),
                    ("privacy", "privacy_score"),
                    ("gov", "governance_score"),
                )
                if field in scoring
            },
            "total_findings": 0,
        },
        report_view_model=report,
        summary={"summary": message},
    )
    sync_governance_decision_fields(view)
    return view


def finite_json_numbers(value: Any) -> Any:
    """Normalize non-finite numbers in an incomplete persisted response."""
    if isinstance(value, float) and not math.isfinite(value):
        return None
    if isinstance(value, dict):
        return {key: finite_json_numbers(child) for key, child in value.items()}
    if isinstance(value, list):
        return [finite_json_numbers(child) for child in value]
    return value


def refresh_governance_decision(payload: Optional[Dict[str, Any]]) -> bool:
    """Validate and project a baseline verdict on a response payload.

    A version stamp does not vouch for the shape or scope of persisted inputs.
    Cached replay is deterministic and uses no new scans.
    """
    if not isinstance(payload, dict):
        return False
    scoped_view = project_scoped_scan_result(payload)
    if scoped_view is not None:
        changed = payload.get("final_verdict") != scoped_view["final_verdict"]
        payload.clear()
        payload.update(scoped_view)
        return changed

    summary = _summary_dict(payload)
    previous = resolve_authoritative_decision(
        {**payload, "summary": summary}, include_scoring=False
    )
    has_evidence = any(
        source.get("governance_bundle") is not None or isinstance(source.get("scoring_v2"), dict)
        for source in (payload, summary)
    )
    changed = authority_changed = incomplete = rebuilt = False
    if has_evidence or resolve_authoritative_decision({**payload, "summary": summary}):
        final, bundle, provider = replay_scan_decision(payload, preserve_incomplete=True)
        rebuilt = provider.rebuilt_bundle is not None
        if provider.completed_files is not None:
            top_analysis = payload.get("virustotal_analysis")
            summary_analysis = summary.get("virustotal_analysis")
            payload["virustotal_analysis"] = project_virustotal_analysis(
                top_analysis or summary_analysis, provider.completed_files
            )
            if summary_analysis:
                summary = {
                    **summary,
                    "virustotal_analysis": project_virustotal_analysis(
                        summary_analysis, provider.completed_files
                    ),
                }
        stored = bundle.get("decision")
        decision = dict(stored) if isinstance(stored, dict) else {}
        decision.pop("decision_version", None)
        decision.pop("replay_status", None)
        decision.update(final)
        if rebuilt:
            scoring = bundle["scoring_v2"]
            decision.update(
                v2_decision=scoring["decision"],
                v2_overall_score=scoring["overall_score"],
                v2_hard_gates=scoring["hard_gates_triggered"],
            )
            _project_rebuilt_scoring(payload, scoring)
            if summary:
                summary = dict(summary)
                _project_rebuilt_scoring(summary, scoring)
        elif PROVIDER_REVIEW_REASON in final["final_reasons"] and isinstance(
            bundle.get("scoring_v2"), dict
        ):
            saved_scoring = payload.get("scoring_v2")
            fallback = {
                key: saved_scoring[key]
                for key in ("decision_authority", "insufficient_data", "insufficient_data_reason")
                if isinstance(saved_scoring, dict) and key in saved_scoring
            }
            payload["scoring_v2"] = {**fallback, **bundle["scoring_v2"]}
        bundle["decision"] = decision
        payload["governance_bundle"] = bundle
        if summary or rebuilt:
            # Keep each record's evidence for subsequent replays while exposing
            # the same authoritative verdict in both public views.
            summary_bundle = summary.get("governance_bundle")
            summary_bundle = (
                {**summary_bundle, "decision": decision}
                if isinstance(summary_bundle, dict) and not rebuilt
                else bundle
            )
            payload["summary"] = {**summary, "governance_bundle": summary_bundle}
        changed = previous is None or previous.verdict != final["final_verdict"]
        authority_changed = previous is None or previous.authority != final["final_authority"]
        incomplete = "replay_status" in final
    clean = finite_json_numbers(payload)
    payload.clear()
    payload.update(clean)
    final = resolve_authoritative_decision(payload, include_scoring=False)
    report = payload.get("report_view_model")
    provider_qualified = final is not None and PROVIDER_REVIEW_REASON in final.reasons
    stale_copy = final is not None and (
        changed
        or authority_changed
        or incomplete
        or rebuilt
        or any(
            isinstance(payload.get(key), str) and payload[key].strip().upper() != final.verdict
            for key in ("final_verdict", "governance_verdict")
        )
        or (final.authority and payload.get("decision_authority") not in (None, final.authority))
    )
    if (provider_qualified or rebuilt) and not isinstance(report, dict):
        scoring = payload.get("scoring_v2") or payload["governance_bundle"].get("scoring_v2")
        score = scoring.get("overall_score") if isinstance(scoring, dict) else None
        report = payload["report_view_model"] = {"scorecard": {"score": score}}
    if stale_copy and isinstance(report, dict):
        if rebuilt or provider_qualified:
            report["highlights"] = {"why_this_score": list(final.reasons)}
            scorecard = report.get("scorecard")
            if not isinstance(scorecard, dict):
                scorecard = report["scorecard"] = {}
            scorecard.pop("confidence", None)
            scoring = payload.get("scoring_v2")
            if isinstance(scoring, dict) and valid_score(scoring.get("overall_score")):
                scorecard["score"] = scoring["overall_score"]
        report.pop("consumer_insights", None)
        report.pop("consumerInsights", None)
        raw = report.get("raw")
        if isinstance(raw, dict):
            raw.pop("executive_summary", None)
        try:
            reconcile_cached_report_decision(report, final.verdict, final.authority)
        except (AttributeError, TypeError, ValueError):
            payload.pop("report_view_model", None)
            logger.warning(
                "[UPGRADE] could not reconcile legacy report copy with the governance decision"
            )
    if stale_copy:
        safe_summary = dict(_summary_dict(payload))
        for key in (
            "one_liner",
            "recommendations",
            "report_view_model",
            "consumer_insights",
            "consumer_summary",
            "unified_summary",
            "consumerInsights",
        ):
            safe_summary.pop(key, None)
        safe_summary["summary"] = {
            "ALLOW": "Persisted baseline security checks passed.",
            "BLOCK": "The baseline security decision blocks this extension.",
            "NEEDS_REVIEW": "The baseline security decision requires manual review.",
        }[final.verdict]
        payload["summary"] = safe_summary

    sync_governance_decision_fields(payload)
    return changed


def has_incomplete_decision_replay(payload: Dict[str, Any]) -> bool:
    bundle = payload.get("governance_bundle")
    decision = bundle.get("decision") if isinstance(bundle, dict) else None
    return isinstance(decision, dict) and decision.get("replay_status") == "incomplete"


def can_persist_legacy_upgrade(stored: dict, served: dict) -> bool:
    """Keep a rebuilt score and its replay inputs together on cached reads."""
    if has_incomplete_decision_replay(served):
        return False
    stored_bundle = stored.get("governance_bundle") or _summary_dict(stored).get("governance_bundle")
    if not isinstance(stored_bundle, dict):
        return True
    served_bundle = served.get("governance_bundle")
    return isinstance(served_bundle, dict) and (
        served_bundle.get("scoring_v2") == stored_bundle.get("scoring_v2")
    )


def _project_rebuilt_scoring(payload: dict, scoring: dict) -> None:
    payload.update(
        scoring_v2=scoring,
        overall_security_score=scoring["overall_score"],
        overall_risk=scoring["risk_level"],
        decision_v2=scoring["decision"],
        decision_reasons_v2=scoring["reasons"],
        overall_confidence=scoring["overall_confidence"],
        insufficient_data=scoring["insufficient_data"],
    )
    for field in ("security_score", "privacy_score", "governance_score", "risk_level"):
        if field in payload:
            payload[field] = scoring[field]


def upgrade_legacy_payload(payload: Optional[Dict[str, Any]], extension_id: str) -> Dict[str, Any]:
    """Upgrade legacy payloads to include scoring_v2 and report_view_model."""
    if payload is None:
        logger.warning(
            "[UPGRADE] upgrade_legacy_payload called with None payload for extension_id=%s",
            extension_id,
        )
        return {}

    # Self-heal a stale governance final_verdict before any scoring fast-path
    # returns, so the authoritative verdict reflects current decision logic even
    # when scoring_v2 is already current (the two are versioned independently).
    had_governance_decision = governance_verdict_from_payload(payload) is not None
    refresh_governance_decision(payload)
    has_scoring_v2_before = bool(
        payload.get("scoring_v2") or (payload.get("governance_bundle") or {}).get("scoring_v2")
    )
    has_report_view_model_before = bool(payload.get("report_view_model"))
    report_view_model_before = payload.get("report_view_model")
    has_consumer_insights_before = bool(
        isinstance(report_view_model_before, dict)
        and report_view_model_before.get("consumer_insights")
    )
    upgraded = False

    # ------------------------------------------------------------------
    # Single authoritative source. The governance node computes the canonical
    # scoring_v2 from the full signal pack (VirusTotal / SAST coverage included)
    # and stores it under governance_bundle.scoring_v2 (the "single source of
    # truth"). A GET-time recompute rebuilds from the top-level analysis fields,
    # which are frequently empty on hydrated rows (the real analyzer output lives
    # under summary/governance_bundle) — silently degrading a good 80 into a
    # false "insufficient data / 65" and making /api/recent and
    # /api/scan/results disagree. If a current-version governance-bundle scoring
    # exists but the top-level copy is stale/degraded, adopt the governance copy
    # as the top-level scoring_v2 and skip the recompute.
    gb_scoring = (payload.get("governance_bundle") or {}).get("scoring_v2") or {}
    top_scoring = payload.get("scoring_v2") or {}
    gb_is_current = (
        isinstance(gb_scoring, dict)
        and gb_scoring.get("overall_score") is not None
        and bool(gb_scoring.get("decision"))
        and gb_scoring.get("scoring_version") == ScoringEngine.VERSION
    )
    top_is_current = (
        isinstance(top_scoring, dict)
        and top_scoring.get("scoring_version") == ScoringEngine.VERSION
    )
    if gb_is_current and not top_is_current:
        adopted = dict(gb_scoring)
        # The governance-bundle copy omits a few top-level-only fields; carry
        # them over so the UI keeps decision-authority / insufficient-data.
        for _k in ("decision_authority", "insufficient_data", "insufficient_data_reason"):
            if adopted.get(_k) is None and top_scoring.get(_k) is not None:
                adopted[_k] = top_scoring.get(_k)
        payload["scoring_v2"] = adopted
        has_scoring_v2_before = True
        logger.info(
            "[UPGRADE] extension_id=%s adopted governance_bundle.scoring_v2 as authoritative (overall=%s, no degrading recompute)",
            extension_id,
            adopted.get("overall_score"),
        )

    if PROVIDER_REVIEW_REASON in payload.get("final_reasons", ()) and (
        had_governance_decision or any(
            isinstance(scoring, dict) and scoring.get("decision") in ("ALLOW", "NEEDS_REVIEW", "BLOCK")
            for scoring in (gb_scoring, top_scoring)
        )
    ):
        # Keep the historical score after qualifying an already-scored report.
        payload["publisher_disclosures"] = build_publisher_disclosures(
            payload.get("metadata"), payload.get("governance_bundle")
        )
        return payload

    force_recompute = False
    try:
        existing_scoring = (
            payload.get("scoring_v2")
            or (payload.get("governance_bundle") or {}).get("scoring_v2")
            or {}
        )
        existing_version = (existing_scoring or {}).get("scoring_version")
        if (
            isinstance(existing_version, str)
            and existing_version
            and existing_version != ScoringEngine.VERSION
        ):
            force_recompute = True
    except Exception:
        force_recompute = False

    # Fast path: skip expensive recompute (SignalPack + ScoringEngine) when we already
    # have scoring_v2 and report_view_model. consumer_insights can be added by
    # ensure_consumer_insights() which is lightweight. Requiring consumer_insights here
    # caused 10-20s delays for scans that had scoring_v2/report_view_model but lacked it.
    if has_scoring_v2_before and has_report_view_model_before and not force_recompute:
        payload["publisher_disclosures"] = build_publisher_disclosures(
            payload.get("metadata"), payload.get("governance_bundle")
        )
        logger.info(
            "[UPGRADE] extension_id=%s, results_payload_upgraded=false (fast path), has_scoring_v2=%s, has_report_view_model=%s",
            extension_id,
            has_scoring_v2_before,
            has_report_view_model_before,
        )
        return payload

    import time as _time

    _upgrade_start = _time.monotonic()
    _UPGRADE_BUDGET_SECONDS = 5  # max wall-clock time for on-the-fly upgrade

    logger.info(
        "[UPGRADE] Upgrading legacy payload for extension_id=%s (has_scoring_v2=%s, has_report_view_model=%s)",
        extension_id,
        has_scoring_v2_before,
        has_report_view_model_before,
    )

    try:
        manifest = payload.get("manifest") or {}
        metadata = payload.get("metadata") or {}
        _summary = payload.get("summary") or {}

        # Source analyzer output with a summary fallback: on hydrated rows the
        # top-level virustotal_analysis / sast_results are frequently empty while
        # the real output is nested under summary. Reading only the top level made
        # the recompute lose VirusTotal coverage and report false "insufficient
        # data". Never drop present analyzer coverage during recompute.
        def _analyzer(field: str) -> Dict[str, Any]:
            top = payload.get(field)
            if top:
                return top
            nested = _summary.get(field) if isinstance(_summary, dict) else None
            return nested or {}

        analysis_results = {
            "permissions_analysis": _analyzer("permissions_analysis"),
            "javascript_analysis": _analyzer("sast_results"),
            "webstore_analysis": _analyzer("webstore_analysis"),
            "virustotal_analysis": _analyzer("virustotal_analysis"),
            "entropy_analysis": _analyzer("entropy_analysis"),
            "impact_analysis": _analyzer("impact_analysis"),
            "privacy_compliance": _analyzer("privacy_compliance"),
            "executive_summary": _summary,
        }

        signal_pack_builder = SignalPackBuilder()
        signal_pack = signal_pack_builder.build(
            scan_id=extension_id,
            analysis_results=analysis_results,
            metadata=metadata,
            manifest=manifest,
            extension_id=extension_id,
        )

        if (not has_scoring_v2_before) or force_recompute:
            user_count = (
                metadata.get("user_count")
                or metadata.get("users")
                or signal_pack.webstore_stats.installs
            )
            scoring_engine = ScoringEngine(weights_version="v1")
            scoring_result = scoring_engine.calculate_scores(
                signal_pack=signal_pack,
                manifest=manifest,
                user_count=user_count if isinstance(user_count, int) else None,
                permissions_analysis=analysis_results.get("permissions_analysis"),
            )

            scoring_v2_payload = scoring_result.model_dump_for_api()
            scoring_v2_payload["weights_version"] = "v1"
            gate_results = scoring_engine.get_gate_results() or []
            scoring_v2_payload["gate_results"] = [
                {
                    "gate_id": g.gate_id,
                    "decision": g.decision,
                    "triggered": g.triggered,
                    "confidence": g.confidence,
                    "reasons": g.reasons,
                }
                for g in gate_results
            ]

            payload["scoring_v2"] = scoring_v2_payload
            logger.info(
                "[UPGRADE] Built scoring_v2 for extension_id=%s (force=%s)",
                extension_id,
                force_recompute,
            )
            upgraded = True

        if (not has_report_view_model_before) or force_recompute:
            _elapsed = _time.monotonic() - _upgrade_start
            if _elapsed > _UPGRADE_BUDGET_SECONDS:
                logger.warning(
                    "[UPGRADE] Skipping report_view_model build — budget exhausted (%.1fs > %ds) for extension_id=%s",
                    _elapsed,
                    _UPGRADE_BUDGET_SECONDS,
                    extension_id,
                )
            else:
                report_view_model = build_report_view_model_safe(
                    manifest=manifest,
                    analysis_results=analysis_results,
                    metadata=metadata,
                    extension_id=extension_id,
                    scan_id=extension_id,
                    skip_llm=True,
                    decision_payload=payload,
                )
                if report_view_model:
                    payload["report_view_model"] = report_view_model
                    logger.info(
                        "[UPGRADE] Built report_view_model for extension_id=%s (force=%s, skip_llm=True, %.1fs)",
                        extension_id,
                        force_recompute,
                        _time.monotonic() - _upgrade_start,
                    )
                    upgraded = True

        ensure_consumer_insights(payload)

        final_has_scoring_v2 = bool(payload.get("scoring_v2"))
        final_has_report_view_model = bool(payload.get("report_view_model"))
        final_report_view_model = payload.get("report_view_model")
        final_has_consumer_insights = bool(
            isinstance(final_report_view_model, dict)
            and final_report_view_model.get("consumer_insights")
        )
        payload["publisher_disclosures"] = build_publisher_disclosures(
            payload.get("metadata"), payload.get("governance_bundle")
        )
        logger.info(
            "[UPGRADE] extension_id=%s, results_payload_upgraded=%s, has_scoring_v2=%s→%s, has_report_view_model=%s→%s, has_consumer_insights=%s→%s",
            extension_id,
            upgraded,
            has_scoring_v2_before,
            final_has_scoring_v2,
            has_report_view_model_before,
            final_has_report_view_model,
            has_consumer_insights_before,
            final_has_consumer_insights,
        )
        return payload

    except Exception as exc:
        logger.error(
            "[UPGRADE] Failed to upgrade legacy payload for extension_id=%s: %s",
            extension_id,
            exc,
        )
        try:
            ensure_consumer_insights(payload)
        except Exception:
            pass
        payload["publisher_disclosures"] = build_publisher_disclosures(
            payload.get("metadata"), payload.get("governance_bundle")
        )
        final_has_scoring_v2 = bool(
            payload.get("scoring_v2") or (payload.get("governance_bundle") or {}).get("scoring_v2")
        )
        final_has_report_view_model = bool(payload.get("report_view_model"))
        final_report_view_model = payload.get("report_view_model")
        final_has_consumer_insights = bool(
            isinstance(final_report_view_model, dict)
            and final_report_view_model.get("consumer_insights")
        )
        logger.info(
            "[UPGRADE] extension_id=%s, results_payload_upgraded=false (error), has_scoring_v2=%s→%s, has_report_view_model=%s→%s, has_consumer_insights=%s→%s",
            extension_id,
            has_scoring_v2_before,
            final_has_scoring_v2,
            has_report_view_model_before,
            final_has_report_view_model,
            has_consumer_insights_before,
            final_has_consumer_insights,
        )
        return payload


def ensure_consumer_insights(payload: Dict[str, Any]) -> Dict[str, Any]:
    """Add consumer_insights to report_view_model when missing."""
    if not isinstance(payload.get("report_view_model"), dict):
        payload["report_view_model"] = {}

    rvm = payload["report_view_model"]
    if rvm.get("consumer_insights") is not None:
        logger.info("consumer_insights_attached=true (already present)")
        return payload

    scoring_v2 = payload.get("scoring_v2")
    if not scoring_v2:
        governance_bundle = payload.get("governance_bundle", {})
        if isinstance(governance_bundle, dict):
            scoring_v2 = governance_bundle.get("scoring_v2")

    decision = resolve_authoritative_decision(payload, include_scoring=False)
    if decision:
        scoring_v2 = {
            **(scoring_v2 if isinstance(scoring_v2, dict) else {}),
            "decision": decision.verdict,
            "decision_authority": decision.authority,
        }

    capability_flags = None
    if isinstance(rvm.get("evidence"), dict):
        capability_flags = rvm["evidence"].get("capability_flags")
    if not capability_flags:
        capability_flags = payload.get("capability_flags")

    host_access_summary = None
    if isinstance(rvm.get("evidence"), dict):
        host_access_summary = rvm["evidence"].get("host_access_summary")
    if not host_access_summary:
        host_access_summary = payload.get("host_access_summary")

    permissions_analysis = payload.get("permissions_analysis")
    if not permissions_analysis and isinstance(rvm.get("evidence"), dict):
        permissions_analysis = rvm["evidence"].get("permissions_summary")

    webstore_metadata = payload.get("metadata")
    if not webstore_metadata and isinstance(rvm.get("evidence"), dict):
        webstore_metadata = rvm["evidence"].get("webstore_metadata")

    network_evidence = payload.get("network_evidence")
    if not network_evidence and isinstance(rvm.get("evidence"), dict):
        network_evidence = rvm["evidence"].get("network_evidence")

    external_domains = payload.get("external_domains")
    if not external_domains and isinstance(rvm.get("evidence"), dict):
        external_domains = rvm["evidence"].get("external_domains")

    try:
        consumer_insights = build_consumer_insights(
            scoring_v2=scoring_v2,
            capability_flags=capability_flags,
            host_access_summary=host_access_summary,
            permissions_analysis=permissions_analysis or {},
            webstore_metadata=webstore_metadata or {},
            network_evidence=network_evidence,
            external_domains=external_domains,
        )
        rvm["consumer_insights"] = consumer_insights
        logger.info("consumer_insights_attached=true (computed)")
    except Exception as exc:
        logger.warning("Failed to compute consumer_insights: %s", exc)
        logger.info("consumer_insights_attached=false")

    if rvm.get("consumer_summary") is None:
        try:
            from extension_shield.core.report_view_model import build_consumer_summary

            rvm["consumer_summary"] = build_consumer_summary(
                report_view_model=rvm,
                scoring_v2=scoring_v2,
            )
            logger.info("consumer_summary_attached=true (computed)")
        except Exception as exc:
            logger.warning("Failed to compute consumer_summary: %s", exc)

    return payload


def _is_i18n_placeholder(text: Any) -> bool:
    """True if text is an unresolved Chrome i18n placeholder (e.g. __MSG_appDesc__)."""
    if not isinstance(text, str):
        return False
    return bool(re.match(r"^__MSG_[A-Za-z0-9@_]+__$", text.strip()))


def _is_extension_id(text: Any) -> bool:
    """True if text looks like a Chrome extension ID (32 lowercase a-p)."""
    if not isinstance(text, str):
        return False
    s = text.strip()
    return len(s) == 32 and all(c in "abcdefghijklmnop" for c in s.lower())


def ensure_description_in_meta(payload: Dict[str, Any]) -> None:
    """Populate meta.description from manifest/metadata when missing (legacy Supabase fix)."""
    rvm = payload.get("report_view_model")
    if not isinstance(rvm, dict):
        return
    meta = rvm.get("meta")
    if not isinstance(meta, dict):
        rvm["meta"] = meta = {}
    if meta.get("description") and not _is_i18n_placeholder(meta.get("description")):
        return  # Already has valid description
    manifest = payload.get("manifest") or {}
    metadata = payload.get("metadata") or {}
    for raw in (manifest.get("description"), metadata.get("description")):
        if raw and isinstance(raw, str) and raw.strip() and not _is_i18n_placeholder(raw):
            meta["description"] = raw.strip()
            return
    # Don't set empty string - let frontend fall through to summary/one_liner


def ensure_name_in_payload(payload: Dict[str, Any]) -> None:
    """Resolve extension_name from metadata/manifest when missing."""
    metadata = payload.get("metadata") or {}
    manifest = payload.get("manifest") or {}
    chrome_stats = metadata.get("chrome_stats") if isinstance(metadata, dict) else {}
    if not isinstance(chrome_stats, dict):
        chrome_stats = {}

    candidates = [
        payload.get("extension_name"),
        metadata.get("title") if isinstance(metadata, dict) else None,
        metadata.get("name") if isinstance(metadata, dict) else None,
        chrome_stats.get("name"),
        manifest.get("name") if isinstance(manifest, dict) else None,
    ]
    resolved = next(
        (
            n
            for n in candidates
            if n
            and isinstance(n, str)
            and n.strip()
            and n.strip() != "Unknown"
            and not _is_i18n_placeholder(n)
            and not _is_extension_id(n)
        ),
        None,
    )
    if resolved:
        resolved = resolved.strip()
        if not payload.get("extension_name") or payload["extension_name"] == payload.get(
            "extension_id"
        ):
            payload["extension_name"] = resolved
        rvm = payload.get("report_view_model")
        if isinstance(rvm, dict):
            meta = rvm.get("meta")
            if isinstance(meta, dict):
                if not meta.get("name") or meta["name"] == "Unknown Extension":
                    meta["name"] = resolved


def log_scan_results_return_shape(path: str, payload: Dict[str, Any]) -> None:
    """Log payload shape for traceability."""
    if not isinstance(payload, dict):
        logger.info(
            "[DEBUG get_scan_results return_shape] path=%s payload_type=%s (non-dict)",
            path,
            type(payload).__name__,
        )
        return

    payload_keys = sorted(list(payload.keys()))
    report_view_model = payload.get("report_view_model")
    has_report_view_model = "report_view_model" in payload
    has_consumer_insights = bool(
        isinstance(report_view_model, dict)
        and report_view_model.get("consumer_insights") is not None
    )
    has_scoring_v2 = "scoring_v2" in payload

    rvm_type = type(report_view_model).__name__ if report_view_model is not None else None
    rvm_keys = (
        sorted(list(report_view_model.keys())) if isinstance(report_view_model, dict) else None
    )

    logger.info(
        "[DEBUG get_scan_results return_shape] path=%s keys=%s has_report_view_model=%s "
        "has_consumer_insights=%s has_scoring_v2=%s report_view_model_type=%s report_view_model_keys=%s",
        path,
        payload_keys,
        has_report_view_model,
        has_consumer_insights,
        has_scoring_v2,
        rvm_type,
        rvm_keys,
    )
