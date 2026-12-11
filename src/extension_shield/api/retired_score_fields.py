"""Remove the retired score fields from API responses (phase 7.7).

The fields are listed in docs/scoring/api-score-fields-migration.md. Reports keep
them in storage until the engine goes (phase 7.6); only what is served changes.

Kept for now, beside ``overall_risk`` and ``risk_level``: the verdict copies in
``scoring_v2`` (``decision``, ``reasons`` and ``decision_authority``). They repeat
the served decision, and installed copies of the browser extension before 1.2.0
may read them when nothing else is present. ``decision_reasons`` is not one: it
holds the score's own reasons.
"""

from typing import Any, Dict, Iterable

# Top-level fields of a report row (detail, batch, list and history).
REPORT_FIELDS = (
    "overall_security_score",
    "security_score",
    "privacy_score",
    "governance_score",
    "overall_confidence",
)
# What stays of a `scoring_v2` block: the served decision, nothing numeric.
SCORING_KEPT = ("decision", "reasons", "decision_authority")
SCORECARD_FIELDS = ("score", "score_label", "confidence", "one_liner")
EXECUTIVE_SUMMARY_FIELDS = (
    "score",
    "score_label",
    "overall_security_score",
    "overall_risk_level",
    "why_this_score",
)
BUNDLE_DECISION_FIELDS = ("v2_decision", "v2_overall_score", "v2_hard_gates")
SECURITY_FINDINGS_FIELDS = ("overall_security_score", "overall_risk_level")
RISK_AND_SIGNALS_FIELDS = ("risk", "signals")
STATISTICS_FIELDS = ("avg_security_score", "high_risk_extensions", "risk_distribution")


def _pop(mapping: Any, keys: Iterable[str]) -> None:
    if isinstance(mapping, dict):
        for key in keys:
            mapping.pop(key, None)


def _decision_copy(scoring: Any) -> Dict[str, Any]:
    if not isinstance(scoring, dict):
        return {}
    return {key: scoring[key] for key in SCORING_KEPT if key in scoring}


def _strip_scoring(container: Dict[str, Any], *, keep_decision: bool) -> None:
    if "scoring_v2" not in container:
        return
    kept = _decision_copy(container["scoring_v2"]) if keep_decision else {}
    if kept:
        container["scoring_v2"] = kept
    else:
        container.pop("scoring_v2")


def strip_bundle(bundle: Any, *, keep_decision: bool = True) -> None:
    """A governance bundle, as served inside a report or the enforcement bundle."""
    if not isinstance(bundle, dict):
        return
    _strip_scoring(bundle, keep_decision=keep_decision)
    _pop(bundle.get("decision"), BUNDLE_DECISION_FIELDS)
    facts = bundle.get("facts")
    if isinstance(facts, dict):
        _pop(facts.get("security_findings"), SECURITY_FINDINGS_FIELDS)


def strip_report_view_model(report: Any) -> None:
    if not isinstance(report, dict):
        return
    _pop(report.get("scorecard"), SCORECARD_FIELDS)
    _pop(report.get("highlights"), ("why_this_score",))
    raw = report.get("raw")
    if isinstance(raw, dict):
        _pop(raw.get("executive_summary"), EXECUTIVE_SUMMARY_FIELDS)


def strip_report(payload: Any) -> Any:
    """One served report row, in place. Returns it for convenience."""
    if not isinstance(payload, dict):
        return payload
    _pop(payload, REPORT_FIELDS)
    _strip_scoring(payload, keep_decision=True)
    _pop(payload.get("risk_and_signals"), RISK_AND_SIGNALS_FIELDS)
    strip_report_view_model(payload.get("report_view_model"))
    strip_bundle(payload.get("governance_bundle"))
    summary = payload.get("summary")
    if isinstance(summary, dict):
        _pop(summary, REPORT_FIELDS)
        _strip_scoring(summary, keep_decision=True)
        strip_bundle(summary.get("governance_bundle"))
        strip_report_view_model(summary.get("report_view_model"))
    return payload


def strip_enforcement(response: Any) -> Any:
    """The enforcement bundle response: `bundle.scoring_v2` goes as a whole."""
    if isinstance(response, dict):
        strip_bundle(response.get("bundle"), keep_decision=False)
    return response


def strip_statistics(stats: Any) -> Any:
    _pop(stats, STATISTICS_FIELDS)
    return stats
