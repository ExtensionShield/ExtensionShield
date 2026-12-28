"""
Helper utilities that keep FastAPI endpoints lean by handling legacy payload upgrades,
report view model construction, and logging the shape of scan results.
"""

import json
import logging
import math
import re
from typing import Any, Dict, List, Optional

from extension_shield.api.commercial_replay import INDEPENDENT_REVIEW, replay_independent_scan
from extension_shield.scoring.decision import RESCAN_NEEDED
from extension_shield.core.report_view_model import (
    build_consumer_insights,
    build_report_view_model,
    reconcile_cached_report_decision,
)
from extension_shield.governance.decision_refresh import has_current_scoring_version
from extension_shield.governance.retired_evidence import strip_retired_provider
from extension_shield.governance.signal_pack import CODE_INVENTORY_VERSION, counted_by_older_rules
from extension_shield.core.summary_generator import decision_context
from extension_shield.utils.verdict_risk import (
    coherent_risk_level,
    decision_assessments,
    is_organization_authority,
    resolve_authoritative_decision,
    stored_risk_level,
    verdict_risk_level,
)
from extension_shield.utils.log_safety import describe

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
    decision_payload: Optional[Dict[str, Any]] = None,
    narration: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    """Safely build the report view model, returning an empty dict on failure.

    ``narration`` is what the workflow's narration step returned, if anything;
    no model is called here.
    """
    decision = resolve_authoritative_decision(decision_payload, include_scoring=False)
    context = None
    if decision and not is_organization_authority(decision.authority):
        context = decision_context(
            (decision_payload or {}).get("governance_bundle"), decision.verdict
        )
    try:
        return build_report_view_model(
            manifest=manifest,
            analysis_results=analysis_results,
            metadata=metadata,
            extension_id=extension_id,
            scan_id=scan_id,
            governance_verdict=decision.verdict if decision else None,
            governance_authority=decision.authority if decision else None,
            governance_reasons=list(decision.reasons) if decision else None,
            decision_context=context,
            narration=narration,
        )
    except Exception as exc:
        logger.warning("Failed to build report_view_model, using empty dict: %s", describe(exc))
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
    rebuild: bool = True,
    scan_id: str = "recompute",
    table: bool = False,
) -> tuple[dict, dict]:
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
                    # Scope affects the verdict and prose, not the identity of a gate.
                    # The scope-redacted response renders a generic reason.
                    gates = removed.get("gate_results")
                    if isinstance(gates, list):
                        safe["scoring_v2"] = {"gate_results": gates}
        evidence.append(safe)

    malformed_copy = any(copy is not None and not isinstance(copy, dict) for copy in copies)
    return replay_independent_scan(
        sources,
        evidence,
        coverage_fallbacks,
        # A scope-redacted view is decided from the saved evidence like any other:
        # the table reads the signal pack, the gates and the rule inputs, never an
        # organization marker, and the view keeps only the verdict and generic text.
        rebuild=rebuild and not malformed_copy,
        scan_id=scan_id,
        table=table and not scoped,
    )


def _table_decided(decision: dict) -> bool:
    """Whether the decision table decided a replayed scan from its saved evidence
    (the executive one-liner) rather than baseline mode (the baseline one-liner)."""
    return "deciding_row" in decision


def project_scoped_scan_result(payload: Dict[str, Any]) -> Optional[Dict[str, Any]]:
    """Build a public baseline view without copying policy prose."""
    if not contains_scoped_decision(payload):
        return None
    decision, _ = replay_scan_decision(payload, scoped=True)
    independent_review = INDEPENDENT_REVIEW in decision["final_reasons"]
    message = {
        "BLOCK": "The baseline security decision blocks this extension.",
        "NEEDS_REVIEW": "The baseline security decision requires manual review.",
        "ALLOW": "The persisted baseline security checks passed.",
    }[decision["final_verdict"]]
    decision["final_reasons"] = [message]
    if "replay_status" in decision:
        if decision["final_verdict"] != "BLOCK":
            decision["final_reasons"].insert(0, RESCAN_NEEDED)
        decision["final_reasons"].append("Stored baseline evidence was incomplete or inconsistent.")
    if independent_review:
        decision["final_reasons"].append(INDEPENDENT_REVIEW)

    # No score is shown or computed; the view carries the
    # decision copies only, which sync_governance_decision_fields fills.
    scoring: Dict[str, Any] = {}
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
    report = {"scorecard": {}, "consumer_insights": {}}
    reconcile_cached_report_decision(
        report, decision["final_verdict"], decision["final_authority"], scored=_table_decided(decision)
    )
    view.update(
        governance_bundle={"decision": decision, "scoring_v2": scoring},
        scoring_v2=scoring,
        overall_risk=coherent_risk_level(decision["final_verdict"], "unknown"),
        risk_and_signals={"total_findings": 0},
        report_view_model=report,
        summary={"summary": message},
    )
    if "replay_status" in decision:
        view["rescan_needed"] = True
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


def code_coverage_view(bundle: Any) -> Dict[str, Any]:
    """Say whether the saved SAST coverage counts today, for clients to display.

    A client cannot know which code inventory this build requires, and a copy of
    that number in the client goes stale each time it changes. The view is
    stamped on every response and never stored.

    ``status`` is what to show: ``complete``, ``partial``, ``not_analyzed``,
    ``no_code``, ``failed``, ``outdated`` (recorded complete by another
    inventory version or counted by older rules: rescan needed) or ``not_recorded``.
    """
    pack = bundle.get("signal_pack") if isinstance(bundle, dict) else None
    sast = pack.get("sast") if isinstance(pack, dict) else None
    sast = sast if isinstance(sast, dict) else {}
    state = sast.get("coverage_state")
    state = state if isinstance(state, str) and state else None
    version = sast.get("coverage_version")
    version = version if type(version) is int else None
    current = (
        state is not None
        and version == CODE_INVENTORY_VERSION
        and not counted_by_older_rules(state, sast.get("flow_coverage"))
    )
    if sast.get("scan_error"):
        status = "failed"
    elif state is None:
        status = "not_recorded"
    elif state == "complete" and not current:
        status = "outdated"
    else:
        status = state

    def count(value: Any) -> Optional[int]:
        return value if type(value) is int and value >= 0 else None

    return {
        "status": status,
        "current": current,
        "recorded_state": state,
        "inventory_version": version,
        "required_inventory_version": CODE_INVENTORY_VERSION,
        "code_files": count(sast.get("code_files")),
        "unanalyzed_files": count(sast.get("unanalyzed_files")),
    }


def served_assessments(payload: Dict[str, Any]) -> Optional[List[Dict[str, str]]]:
    """The assessments behind the served verdict, for list and batch rows.

    See ``utils.verdict_risk.decision_assessments``; the PDF report reads the
    same function.
    """
    return decision_assessments(payload)


_LAYER_FIELDS = ("security_layer", "privacy_layer", "governance_layer")


def _stored_layers(payload: dict) -> list[dict]:
    """The layer factors a report was saved with, from its first stored scoring block."""
    summary = _summary_dict(payload)
    for source in (payload, summary, summary.get("governance_bundle"), payload.get("governance_bundle")):
        scoring = source.get("scoring_v2") if isinstance(source, dict) else None
        if isinstance(scoring, dict) and any(isinstance(scoring.get(f), dict) for f in _LAYER_FIELDS):
            return [{f: scoring[f]} for f in _LAYER_FIELDS if isinstance(scoring.get(f), dict)]
    return []


def _project_independent_replay(payload: dict, detail: bool = False) -> bool:
    previous = resolve_authoritative_decision(payload, include_scoring=False)
    decision, bundle = replay_scan_decision(payload, table=detail)
    # Served beside the bundle, on detail reads only; a list never carries findings.
    table_record = bundle.pop("decision_table", None)
    scoring = bundle["scoring_v2"]
    bundle["decision"] = decision
    stored_scoring = payload.get("scoring_v2")
    # No score is computed. A report the table decides, saved
    # with the score's layer factors, keeps them as saved for the views built
    # from them (the findings count and the consumer insights), as the engine
    # rebuilt them before. A report the table cannot replay never had them.
    if _table_decided(decision):
        for layer in _stored_layers(payload):
            scoring.update(layer)
    # The risk level a report was saved with stays; a report saved without one
    # takes the verdict's (no score is computed).
    risk = coherent_risk_level(
        decision["final_verdict"], stored_risk_level(payload) or verdict_risk_level(decision["final_verdict"])
    )
    current = (
        has_current_scoring_version(stored_scoring)
        and "replay_status" not in decision
        # Saved prose describes the saved verdict; drop it when replay changes that.
        and (previous is None or previous.verdict == decision["final_verdict"])
    )
    # Legacy prose and layer commentary may still assert a VirusTotal finding.
    report = payload.get("report_view_model")
    report = report if isinstance(report, dict) else {}
    report = dict(report) if current else {
        key: report[key] for key in ("meta", "evidence", "privacy_snapshot") if key in report
    }
    scorecard = report.get("scorecard")
    highlights = report.get("highlights")
    report["scorecard"] = dict(scorecard) if isinstance(scorecard, dict) else {}
    report["scorecard"].pop("score", None)
    report["highlights"] = dict(highlights) if isinstance(highlights, dict) else {}
    report["highlights"]["why_this_score"] = decision["final_reasons"]
    reconcile_cached_report_decision(
        report, decision["final_verdict"], decision["final_authority"], scored=_table_decided(decision)
    )
    for field in (
        "decision_table", "assessments", "risk_and_signals", "gate_results",
        "hard_gates_triggered", "gate_reasons", "gate_penalty",
        "overall_score", "overallSecurityScore", "securityScore",
    ):
        payload.pop(field, None)
    if not current:
        for field in (
            "governance_report", "executive_summary", "consumer_insights", "consumerInsights",
            "consumer_summary", "unified_summary", "layer_details", "layerDetails", "total_risk_score",
        ):
            payload.pop(field, None)
    payload.update(
        governance_bundle=bundle, scoring_v2=scoring, report_view_model=report,
        overall_risk=risk, risk_level=risk,
        decision_v2=decision["final_verdict"], decision_reasons_v2=decision["final_reasons"],
        insufficient_data=scoring.get("insufficient_data", False),
        summary={
            "governance_bundle": bundle,
            "scoring_v2": scoring,
            "final_verdict": decision["final_verdict"],
            "governance_verdict": decision["final_verdict"],
            "final_authority": decision["final_authority"],
            "final_reasons": decision["final_reasons"],
            "summary": " ".join(decision["final_reasons"]),
        },
    )
    for key in ("overall_security_score", "security_score", "privacy_score", "governance_score", "overall_confidence"):
        payload.pop(key, None)
    if table_record is not None:
        payload["decision_table"] = table_record
    clean = finite_json_numbers(strip_retired_provider(payload))
    payload.clear()
    payload.update(clean)
    sync_governance_decision_fields(payload)
    payload["code_coverage"] = code_coverage_view(payload.get("governance_bundle"))
    assessments = served_assessments(payload)
    if assessments is not None:
        payload["assessments"] = assessments
    if "replay_status" in decision:
        payload["rescan_needed"] = True
    else:
        payload.pop("rescan_needed", None)
    return previous is None or previous.verdict != decision["final_verdict"]


def _has_saved_analysis(source: dict) -> bool:
    report = source.get("report_view_model")
    return (
        source.get("status") == "completed"
        or source.get("governance_bundle") is not None
        or any(isinstance(source.get(key), dict) for key in ("scoring_v2", "risk_and_signals"))
        or any(source.get(key) is not None for key in (
            "overall_security_score", "security_score", "overall_score",
            "overallSecurityScore", "securityScore",
        ))
        or (isinstance(report, dict) and isinstance(report.get("scorecard"), dict))
        or resolve_authoritative_decision({**source, "summary": None}) is not None
    )


def refresh_governance_decision(payload: Optional[Dict[str, Any]], *, detail: bool = False) -> bool:
    """Validate and project a baseline verdict on a response payload.

    A version stamp does not vouch for the shape or scope of persisted inputs.
    Cached replay is deterministic and uses no new scans. With `detail`, a
    complete replay also sets `decision_table` (ADR 0006); without it the key
    is removed, so list responses never carry findings.
    """
    if not isinstance(payload, dict):
        return False
    scoped_view = project_scoped_scan_result(payload)
    if scoped_view is not None:
        changed = payload.get("final_verdict") != scoped_view["final_verdict"]
        payload.clear()
        payload.update(scoped_view)
        return changed
    if not any(_has_saved_analysis(source) for source in (payload, _summary_dict(payload))):
        if isinstance(payload.get("summary"), str) and (summary := _summary_dict(payload)):
            payload["summary"] = summary
        payload.pop("decision_table", None)
        payload.pop("assessments", None)
        clean = strip_retired_provider(payload)
        payload.clear()
        payload.update(clean)
        return False
    return _project_independent_replay(payload, detail)


def rescan_needed(payload: Optional[Dict[str, Any]], *, scoped: bool = False) -> bool:
    """True for a projected report that the decision table did not decide.

    These are reports saved without the evidence the table reads (older
    reports). They keep the baseline verdict they are served today, never an
    allow, and a scan request rescans them. Call it after
    `refresh_governance_decision`, or with `scoped` on the public view that
    `project_scoped_scan_result` returns. An organization's own decision is
    never flagged; nor is a row without saved analysis (failed or pending scans
    have their own handling).
    """
    if not isinstance(payload, dict):
        return False
    if _served_decision(payload).get("replay_status") == "incomplete":
        return True
    if scoped:
        return False
    return _undecided(payload)


def needs_rescan(payload: Optional[Dict[str, Any]], *, scoped: bool = False) -> bool:
    """True for a projected report that is not served: reads treat it as not scanned.

    An older report the table did not decide is served with its block or
    review verdict (see `rescan_needed`). Only an outcome that is neither is
    held back, so an allow is never served without the table's assessments.
    """
    if not isinstance(payload, dict):
        return False
    decision = _served_decision(payload)
    if decision.get("replay_status") == "incomplete":
        return decision.get("final_verdict") not in ("BLOCK", "NEEDS_REVIEW")
    if scoped:
        return False
    return _undecided(payload)


def _served_decision(payload: Dict[str, Any]) -> Dict[str, Any]:
    bundle = payload.get("governance_bundle")
    decision = bundle.get("decision") if isinstance(bundle, dict) else None
    return decision if isinstance(decision, dict) else {}


def _undecided(payload: Dict[str, Any]) -> bool:
    decision = _served_decision(payload)
    if not any(_has_saved_analysis(source) for source in (payload, _summary_dict(payload))):
        return False
    summary = _summary_dict(payload)
    if any(
        is_organization_authority(source.get(key))
        for source in (payload, summary, decision)
        for key in ("authority", "final_authority", "decision_authority")
    ):
        return False
    return served_assessments(payload) is None


def has_incomplete_decision_replay(payload: Dict[str, Any]) -> bool:
    bundle = payload.get("governance_bundle")
    decision = bundle.get("decision") if isinstance(bundle, dict) else None
    return isinstance(decision, dict) and decision.get("replay_status") == "incomplete"


def upgrade_legacy_payload(payload: Optional[Dict[str, Any]], extension_id: str) -> Dict[str, Any]:
    """Project a saved report without writing a migrated score back to storage."""
    if payload is None:
        logger.warning("No saved report for this extension")
        return {}
    refresh_governance_decision(payload, detail=True)
    payload["publisher_disclosures"] = build_publisher_disclosures(
        payload.get("metadata"), payload.get("governance_bundle")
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
        logger.warning("Failed to compute consumer_insights: %s", describe(exc))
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
            logger.warning("Failed to compute consumer_summary: %s", describe(exc))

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
