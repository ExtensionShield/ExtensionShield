"""Replay saved scans using independent evidence and filter retired provider data."""

import re

from pydantic import ValidationError

from extension_shield.governance.decision_refresh import (
    _validated_coverage,
    _validated_gates,
    replay_final_decision,
    valid_score,
)
from extension_shield.governance.signal_pack import SignalPack
from extension_shield.scoring.engine import ScoringEngine
from extension_shield.scoring.gates import HardGates
from extension_shield.utils.verdict_risk import (
    is_organization_authority,
    resolve_authoritative_decision,
)

INDEPENDENT_REVIEW = "Saved independent analysis could not be verified. Manual review is required."
HISTORICAL_BLOCK_REVIEW = (
    "The historical block requires manual review under independent commercial scoring."
)
INDEPENDENT_GATES = frozenset(HardGates.GATES)
RETIRED_RULE_IDS = {"CWS_LIMITED_USE::R10", "ENTERPRISE_GOV_BASELINE::R8"}
_RETIRED_IDS = RETIRED_RULE_IDS | {
    "VT_MALWARE", "VIRUSTOTAL_HIT", "F_VIRUSTOTAL_CONSENSUS",
    "broad_access_with_vt_detection", "ENT_SEC_003", "ENTERPRISE_GOV_BASELINE::GUIDE_5",
}
_RETIRED_NAMES = (
    "VirusTotal", "Antivirus scan", "Malware / Adware Detection", "Known Malware Detected",
)
_RETIRED_CLAIM = re.compile(
    r"virus[\s_.-]*total|\bVT_MALWARE\b|\bantivirus (?:engines?|flags?|scan(?: results)?)\b|"
    r"\b(?:known malware signature detected|malware/adware detected)\b",
    re.IGNORECASE,
)
_REPORT_COPY_FIELDS = {
    "executive_summary", "consumer_insights", "consumerInsights", "consumer_summary",
    "unified_summary", "layer_details", "layerDetails", "governance_report", "rule_results",
    "highlights", "scorecard", "impact_cards", "impact_analysis", "privacy_snapshot",
    "privacy_compliance", "raw", "summary", "error", "governance_error",
}
_SOURCE_FIELDS = {"manifest", "metadata", "meta", "store_listing", "webstore_metadata"}
_POLICY_FIELDS = ("facts", "signals", "context", "store_listing")


def _dict(value):
    return value if isinstance(value, dict) else {}


def mentions_retired_provider(text):
    return isinstance(text, str) and _RETIRED_CLAIM.search(text) is not None


def _retired_entry(value, *, named=False):
    if isinstance(value, str):
        return value in _RETIRED_IDS or value.startswith("vt:detection:")
    if not isinstance(value, dict):
        return False
    return (
        any(_retired_entry(value.get(field)) for field in (
            "gate_id", "type", "rule_id", "factor_id", "citation_id",
        ))
        or value.get("tool_name") == "virustotal"
        or (named and value.get("name") in _RETIRED_NAMES)
        or mentions_retired_provider(value.get("provenance"))
    )


def strip_retired_provider(value, *, prose=False):
    """Strip retired evidence and generated claims from copies of stored reports."""
    if isinstance(value, dict):
        return {
            key: strip_retired_provider(
                child, prose=(prose or key in _REPORT_COPY_FIELDS) and key not in _SOURCE_FIELDS
            )
            for key, child in value.items()
            if not (isinstance(key, str) and key.lower().replace("_", "").startswith("virustotal"))
            and not _retired_entry(key)
            and not (isinstance(child, dict) and _retired_entry(child))
            and not ((prose or key in _REPORT_COPY_FIELDS) and mentions_retired_provider(child))
        }
    if isinstance(value, list):
        return [
            strip_retired_provider(child, prose=prose) for child in value
            if not _retired_entry(child, named=True)
            and not (prose and mentions_retired_provider(child))
        ]
    return value


def _independent_pack(raw: dict) -> dict:
    cleaned = {key: value for key, value in raw.items() if key != "virustotal"}
    if isinstance(cleaned.get("evidence"), list):
        cleaned["evidence"] = [
            item for item in cleaned["evidence"] if _dict(item).get("tool_name") != "virustotal"
        ]
    return cleaned


def _independent_bundle(bundle: dict) -> dict:
    safe = {key: bundle[key] for key in (*_POLICY_FIELDS, "signal_pack") if key in bundle}
    if isinstance(safe.get("signal_pack"), dict):
        safe["signal_pack"] = _independent_pack(safe["signal_pack"])
    if isinstance(safe.get("facts"), dict):
        safe["facts"] = dict(safe["facts"])
        findings = safe["facts"].get("security_findings")
        if isinstance(findings, dict):
            safe["facts"]["security_findings"] = {
                key: value for key, value in findings.items() if not key.startswith("virustotal_")
            }
    signal_obj = safe.get("signals")
    signals = signal_obj.get("signals") if isinstance(signal_obj, dict) else signal_obj
    if isinstance(signals, list):
        retained = [
            item for item in signals if _dict(item).get("type") != "VIRUSTOTAL_HIT"
        ]
        safe["signals"] = (
            {**signal_obj, "signals": retained} if isinstance(signal_obj, dict) else retained
        )
    index = _dict(bundle.get("evidence_index"))
    if index:
        safe["evidence_index"] = {"scan_id": index.get("scan_id"), "evidence": {}}
    if isinstance(index.get("evidence"), dict):
        safe["evidence_index"] = {
            **index,
            "evidence": {
                key: item
                for key, item in index["evidence"].items()
                if not _retired_entry(item)
            },
        }
    rules = bundle.get("rule_results")
    if isinstance(rules, dict) and isinstance(rules.get("rule_results"), list):
        safe["rule_results"] = {
            **rules,
            "rule_results": [
                rule
                for rule in rules["rule_results"]
                if isinstance(_dict(rule).get("rule_id"), str)
                and rule["rule_id"] not in RETIRED_RULE_IDS
            ],
        }
    return safe


def _historical_block(sources: tuple[dict, ...], evidence: list[dict]) -> bool:
    if any(
        _dict(bundle.get("decision")).get("historical_block_review") is True for bundle in evidence
    ):
        return True
    for source in sources:
        historical = resolve_authoritative_decision({**source, "summary": None})
        if (
            historical
            and historical.verdict == "BLOCK"
            and not is_organization_authority(historical.authority)
        ):
            return True
    return False


def _saved_pack(sources, bundles) -> tuple[SignalPack, dict] | None:
    if not bundles or any(
        any(item.get(field) != bundles[0].get(field) for field in (*_POLICY_FIELDS, "signal_pack"))
        for item in bundles[1:]
    ):
        return None
    saved_pack = bundles[0].get("signal_pack")
    manifests = [source["manifest"] for source in sources if source.get("manifest")]
    if (
        not isinstance(saved_pack, dict)
        or not manifests
        or not isinstance(manifests[0], dict)
        or type(manifests[0].get("manifest_version")) is not int
        or any(manifest != manifests[0] for manifest in manifests)
    ):
        return None
    pack = SignalPack.model_validate(saved_pack, strict=False)
    if (
        pack.created_at.utcoffset() is None
        or pack.model_dump(mode="json") != saved_pack
        or any(
            source.get("extension_id") not in (None, "", pack.extension_id) for source in sources
        )
    ):
        return None
    return pack, manifests[0]


def _independent_block_gates(scoring: dict) -> list[dict]:
    gates = scoring.get("gate_results")
    return (
        [
            {
                **gate,
                "reasons": [
                    reason for reason in gate["reasons"] if not mentions_retired_provider(reason)
                ] or ["A stored baseline security gate requires blocking."],
            }
            for gate in gates
            if isinstance(gate, dict)
            and isinstance(gate.get("gate_id"), str)
            and gate["gate_id"] in INDEPENDENT_GATES
            and gate.get("decision") == "BLOCK"
            and _validated_gates({"gate_results": [gate]})[2]
        ]
        if isinstance(gates, list)
        else []
    )


def score_saved_pack(pack: SignalPack, manifest: dict) -> dict:
    engine = ScoringEngine()
    result = engine.calculate_scores(
        pack, manifest, user_count=pack.webstore_stats.installs, as_of=pack.created_at
    )
    scoring = result.model_dump_for_api()
    explanation = engine.get_explanation()
    scoring.update(
        weights_version=engine.weights_version,
        created_at=pack.created_at.isoformat(),
        explanation=explanation.to_dict() if explanation else None,
        gate_results=[
            {
                "gate_id": gate.gate_id,
                "decision": gate.decision,
                "triggered": gate.triggered,
                "confidence": gate.confidence,
                "reasons": gate.reasons,
            }
            for gate in engine.get_gate_results()
        ],
    )
    return scoring


def replay_independent_scan(
    sources: tuple[dict, ...],
    evidence: list[dict],
    flat: tuple[dict, ...],
    *,
    rebuild: bool,
    scan_id: str,
) -> tuple[dict, dict]:
    bundles = [_independent_bundle(bundle) for bundle in evidence]
    saved_scores = [_dict(bundle.get("scoring_v2")) for bundle in evidence] + list(flat)
    gate_evidence = tuple(
        {"gate_results": _independent_block_gates(scores)} for scores in saved_scores
    )
    saved_blocks = {gate["gate_id"] for entry in gate_evidence for gate in entry["gate_results"]}
    # Projection collapses the persisted copies. A later read must not treat
    # the surviving copy as proof that the original conflict was resolved.
    already_incomplete = any(
        stored.get("replay_status") == "incomplete"
        and isinstance(stored.get("final_reasons"), list)
        and INDEPENDENT_REVIEW in stored["final_reasons"]
        for stored in (_dict(bundle.get("decision")) for bundle in evidence)
    )
    historical_block = _historical_block(sources, evidence)
    if rebuild and not already_incomplete:
        try:
            inputs = _saved_pack(sources, bundles)
            if inputs:
                pack, manifest = inputs
                scoring = score_saved_pack(pack, manifest)
                bundle = {**bundles[0], "scoring_v2": scoring}
                decision = replay_final_decision((bundle,), scan_id=scan_id)
                rebuilt_blocks = {gate["gate_id"] for gate in _independent_block_gates(scoring)}
                if "replay_status" not in decision and saved_blocks <= rebuilt_blocks:
                    if historical_block and decision["final_verdict"] != "BLOCK":
                        decision = replay_final_decision(
                            (bundle,),
                            manual_review_reasons=(HISTORICAL_BLOCK_REVIEW,),
                            scan_id=scan_id,
                        )
                        decision["historical_block_review"] = True
                    return decision, bundle
        except (AttributeError, KeyError, TypeError, ValueError, OverflowError, ValidationError):
            pass

    # Historical coverage gaps remain useful context even when scores cannot
    # be reconstructed. Retain only reasons that describe independent evidence.
    coverage = list(dict.fromkeys(
        reason for scores in saved_scores
        for reason in _validated_coverage(scores, {})[0]
        if reason.startswith(("SAST ", "Limited threat coverage: independent network", "Analysis coverage was limited"))
    ))
    # Without sufficient inputs, historic numeric scores cannot substantiate an
    # independent block. Keep only affirmative, validated independent evidence.
    decision = replay_final_decision(
        tuple(bundles),
        legacy_scoring=gate_evidence,
        qualified=True,
        provider_review_reason=INDEPENDENT_REVIEW,
        manual_review_reasons=tuple(coverage),
        scan_id=scan_id,
    )
    fallback = next(
        (score for score in saved_scores if valid_score(score.get("overall_score"))), {}
    )
    historical_score = fallback.get("overall_score")
    if historical_score is None:
        historical_score = next(
            (
                source[key]
                for source in sources
                for key in ("overall_security_score", "security_score")
                if valid_score(source.get(key))
            ),
            None,
        )
    gates = []
    for entry in gate_evidence:
        for gate in entry["gate_results"]:
            if gate not in gates:
                gates.append(gate)
    scoring = {
        "overall_score": historical_score,
        "decision": decision["final_verdict"],
        "reasons": decision["final_reasons"],
        "decision_authority": decision["final_authority"],
        "coverage_review_reasons": [*coverage, INDEPENDENT_REVIEW],
        "gate_results": gates,
    }
    return decision, {**(bundles[0] if bundles else {}), "scoring_v2": scoring}
