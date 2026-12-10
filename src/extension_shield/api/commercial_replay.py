"""Replay saved scans using independent evidence and filter retired provider data."""

import logging

from pydantic import ValidationError

from extension_shield.governance.decision_refresh import (
    DECISION_VERSION,
    _validated_coverage,
    _validated_gates,
    _validated_rules,
    evaluate_saved_rules,
    replay_final_decision,
)
from extension_shield.governance.retired_evidence import mentions_retired_provider, strip_retired_provider
from extension_shield.governance.signal_pack import SAST_COVERAGE_FIELDS, SignalPack
from extension_shield.scoring import decision as decision_authority
from extension_shield.scoring import decision_table
from extension_shield.scoring.coverage import evaluate_coverage, worded_gaps
from extension_shield.scoring.engine import ScoringEngine
from extension_shield.scoring.gates import (
    PM_REMOTE_CODE_REASON,
    HardGates,
    is_retired_remote_code_rule,
)

logger = logging.getLogger(__name__)

INDEPENDENT_REVIEW = "Saved independent analysis could not be verified. Manual review is required."
_POLICY_FIELDS = ("facts", "signals", "context", "store_listing")


def _dict(value):
    return value if isinstance(value, dict) else {}


def _independent_bundle(bundle: dict) -> dict:
    safe = {key: bundle[key] for key in (*_POLICY_FIELDS, "signal_pack") if key in bundle}
    index = _dict(bundle.get("evidence_index"))
    if index:
        safe["evidence_index"] = (
            index if isinstance(index.get("evidence"), dict)
            else {"scan_id": index.get("scan_id"), "evidence": {}}
        )
    rules = bundle.get("rule_results")
    if isinstance(rules, dict) and isinstance(rules.get("rule_results"), list):
        safe["rule_results"] = {
            **rules,
            "rule_results": [
                rule
                for rule in rules["rule_results"]
                if isinstance(_dict(rule).get("rule_id"), str)
            ],
        }
    return strip_retired_provider(safe)


def _round_trip(pack: SignalPack, saved_pack: dict) -> dict:
    """Dump the validated pack, leaving out coverage fields an older pack never saved.

    Their absence reads as unrecorded coverage, which keeps the replay in review.
    """
    dumped = pack.model_dump(mode="json")
    saved_sast = saved_pack.get("sast")
    if isinstance(saved_sast, dict):
        for key in SAST_COVERAGE_FIELDS:
            if key not in saved_sast:
                dumped["sast"].pop(key, None)
    return dumped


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
        or _round_trip(pack, saved_pack) != saved_pack
        or any(
            source.get("extension_id") not in (None, "", pack.extension_id) for source in sources
        )
    ):
        return None
    return pack, manifests[0]


def _independent_block_gates(scoring: dict) -> list[dict]:
    gates = scoring.get("gate_results")
    if not isinstance(gates, list):
        return []
    blocks = []
    for gate in gates:
        reasons, _, complete = _validated_gates({"gate_results": [gate]})
        if complete and reasons:
            cleaned = strip_retired_provider(gate, prose=True)
            cleaned["reasons"] = list(reasons[0])
            blocks.append(cleaned)
    return blocks


def _only_retired_rule_blocked(pack: SignalPack, gate_evidence, missing: set) -> bool:
    """Whether the saved blocks a rebuild no longer produces came from the retired test rule.

    True only when the one missing block is PURPOSE_MISMATCH, its sole saved
    reason is remote code, and the saved findings include `test.import_scripts`.
    A valid remote-code finding would have blocked the rebuild as well.
    """
    if missing != {"PURPOSE_MISMATCH"}:
        return False
    saved = [
        gate for entry in gate_evidence for gate in entry["gate_results"]
        if gate["gate_id"] == "PURPOSE_MISMATCH"
    ]
    return (
        all(gate["reasons"] == [PM_REMOTE_CODE_REASON] for gate in saved)
        and any(is_retired_remote_code_rule(f.check_id) for f in pack.sast.deduped_findings)
    )


def score_saved_pack(pack: SignalPack, manifest: dict) -> dict:
    return _rescore(pack, manifest)[0]


def _table_decision(
    pack: SignalPack,
    bundle: dict,
    gates,
    scan_id: str,
    *,
    extension_id: str,
    coverage_review_reasons=(),
) -> tuple | None:
    """The decision table's decision and its record, re-derived from the evidence
    the replay just used.

    Never the stored copy: it always comes from the saved signal pack, the saved
    rule inputs and the current policy document. None when it cannot be derived.
    """
    try:
        rules, load_errors = evaluate_saved_rules(bundle, scan_id)
        if load_errors:
            return None
        coverage = evaluate_coverage(pack)
        decision, findings, observations = decision_table.evaluate(
            extension_id=extension_id,
            gate_results=gates,
            rule_results=rules.rule_results,
            sast_findings=pack.sast.deduped_findings,
            subject_id=_dict(bundle.get("facts")).get("artifact_hash"),
            coverage_gaps=list(worded_gaps(coverage, list(coverage_review_reasons))),
            analyzed=coverage.analyzed,
        )
        return decision, decision_table.summarize(decision, findings, observations)
    except Exception:
        logger.warning("Could not replay the decision table for a saved scan", exc_info=True)
        return None


def _gate_results(gates) -> list[dict]:
    return [
        {
            "gate_id": gate.gate_id,
            "decision": gate.decision,
            "triggered": gate.triggered,
            "confidence": gate.confidence,
            "reasons": gate.reasons,
        }
        for gate in gates
    ]


def _rescore(pack: SignalPack, manifest: dict, gates=None) -> tuple:
    """The rebuilt scoring block, with the engine result and gate results behind it."""
    if gates is None:
        gates = HardGates().evaluate_all(pack, manifest)
    engine = ScoringEngine()
    result = engine.calculate_scores(
        pack,
        manifest,
        user_count=pack.webstore_stats.installs,
        as_of=pack.created_at,
        gate_results=gates,
    )
    scoring = result.model_dump_for_api()
    explanation = engine.get_explanation()
    snapshot_time = pack.created_at.isoformat()
    scoring.update(
        weights_version=engine.weights_version,
        created_at=snapshot_time,
        explanation={**explanation.to_dict(), "computed_at": snapshot_time} if explanation else None,
        gate_results=_gate_results(gates),
    )
    return scoring, result, gates


def _replay_by_table(
    pack: SignalPack, manifest: dict, bundle: dict, saved_blocks: set, gate_evidence, scan_id: str, table: bool
) -> tuple[dict, dict]:
    """Decide a saved scan with the decision table alone.

    The verdict comes from the saved signal pack, the gates, the saved rule
    inputs and coverage. The engine still runs, but only to fill the deprecated
    score fields and one coverage wording; if it fails, the verdict is the same
    and the score fields are empty. Raises ValueError when the table cannot
    decide, so the caller sends the scan to manual review.
    """
    if not _validated_rules(bundle, scan_id)[2]:
        # Same rule-input check as the weighted replay: missing inputs or a rule
        # that failed to evaluate send the scan to manual review.
        raise ValueError("the saved rule inputs could not be replayed")
    gates = HardGates().evaluate_all(pack, manifest)
    gate_results = _gate_results(gates)
    rebuilt_blocks = {gate["gate_id"] for gate in _independent_block_gates({"gate_results": gate_results})}
    missing = saved_blocks - rebuilt_blocks
    if missing and not _only_retired_rule_blocked(pack, gate_evidence, missing):
        raise ValueError("a saved block gate is not reproduced by the saved evidence")
    try:
        scoring, result, _ = _rescore(pack, manifest, gates)
        review_reasons = result.coverage_review_reasons
    except Exception:
        logger.warning("Could not rebuild the deprecated score fields for a saved scan", exc_info=True)
        scoring, review_reasons = {"overall_score": None, "gate_results": gate_results}, ()
    scored = {**bundle, "scoring_v2": scoring}
    replayed = _table_decision(
        pack,
        scored,
        gates,
        scan_id,
        extension_id=pack.extension_id or "",
        coverage_review_reasons=review_reasons,
    )
    if replayed is None:
        raise ValueError("the decision table could not be replayed")
    final, summary = replayed
    reasons = list(dict.fromkeys(final.reasons))
    decision = {
        "final_verdict": final.verdict.value,
        "final_authority": final.authority,
        "final_reasons": reasons,
        "insufficient_data": final.insufficient_data,
        "decision_version": DECISION_VERSION,
        **decision_table.decision_fields(summary),
    }
    scoring.update(decision=final.verdict.value, reasons=reasons, decision_authority=final.authority)
    if table:
        scored["decision_table"] = decision_table.stored_record(summary, authoritative=True)
    return decision, scored


def replay_independent_scan(
    sources: tuple[dict, ...],
    evidence: list[dict],
    flat: tuple[dict, ...],
    *,
    rebuild: bool,
    scan_id: str,
    table: bool = False,
) -> tuple[dict, dict]:
    """Replay a saved scan. With `table`, a complete replay also carries the
    decision table's record under `decision_table` in the returned bundle."""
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
    if rebuild and not already_incomplete:
        try:
            inputs = _saved_pack(sources, bundles)
            if inputs and decision_authority.TABLE_DECIDES:
                pack, manifest = inputs
                return _replay_by_table(
                    pack, manifest, bundles[0], saved_blocks, gate_evidence, scan_id, table
                )
            if inputs:
                pack, manifest = inputs
                scoring, result, gates = _rescore(pack, manifest)
                bundle = {**bundles[0], "scoring_v2": scoring}
                decision = replay_final_decision((bundle,), scan_id=scan_id)
                rebuilt_blocks = {gate["gate_id"] for gate in _independent_block_gates(scoring)}
                missing = saved_blocks - rebuilt_blocks
                if "replay_status" not in decision and (
                    not missing or _only_retired_rule_blocked(pack, gate_evidence, missing)
                ):
                    # Rollback mode: the weighted chain decides; the table record is shadow.
                    replayed = (
                        _table_decision(
                            pack,
                            bundle,
                            gates,
                            scan_id,
                            extension_id=result.extension_id or "",
                            coverage_review_reasons=result.coverage_review_reasons,
                        )
                        if table
                        else None
                    )
                    if replayed is not None:
                        bundle["decision_table"] = decision_table.stored_record(
                            replayed[1], authoritative=False
                        )
                    return decision, bundle
        except (AttributeError, KeyError, TypeError, ValueError, OverflowError, ValidationError):
            pass

    # Historical coverage gaps remain useful context even when scores cannot
    # be reconstructed. Retain only reasons that describe independent evidence.
    coverage = list(dict.fromkeys(
        reason for scores in saved_scores
        for reason in _validated_coverage(scores, {})[0]
        if not mentions_retired_provider(reason)
        and reason.startswith((
            "SAST ", "Limited threat coverage: independent network", "Analysis coverage was limited",
        ))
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
    gates = []
    for entry in gate_evidence:
        for gate in entry["gate_results"]:
            if gate not in gates:
                gates.append(gate)
    scoring = {
        "overall_score": None,
        "decision": decision["final_verdict"],
        "reasons": decision["final_reasons"],
        "decision_authority": decision["final_authority"],
        "coverage_review_reasons": [*coverage, INDEPENDENT_REVIEW],
        "gate_results": gates,
    }
    return decision, {**(bundles[0] if bundles else {}), "scoring_v2": scoring}
