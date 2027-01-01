"""Remove the retired score fields from API responses.

The fields are listed in docs/scoring/api-score-fields-migration.md. Reports keep
them in storage until the engine goes; only what is served changes.

Kept for now, beside ``overall_risk`` and ``risk_level``: the verdict copies in
``scoring_v2`` (``decision``, ``reasons`` and ``decision_authority``). They repeat
the served decision, and installed copies of the browser extension before 1.2.0
may read them when nothing else is present. ``decision_reasons`` is not one: it
holds the score's own reasons.
"""

from typing import Any, Callable, Dict, Iterable

from extension_shield.api.served_errors import scrub as _scrub_provider_errors
from extension_shield.core.analyzers import password_run, trial_run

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
# Kept with the stored scan, and not part of a served report: how each analyzer's
# run ended, the record of the package's bytes as they were received, and the
# evidence record that holds both with the decision's inputs.
STORED_ONLY_FIELDS = ("analyzer_runs", "intake", "evidence_record")
# The same inside the code scan's result: which rule ran out of time on which file.
STORED_ONLY_SAST_FIELDS = ("rule_timeouts",)
# And inside the coverage of the data-flow rules: how far they read each script, how
# the call of the rule for the value of a password field ended, and what the rules on
# trial noted.
STORED_ONLY_FLOW_FIELDS = ("traced", password_run.KEY, trial_run.KEY)
# And inside the store listing: what the page's privacy section says.
STORED_ONLY_LISTING_FIELDS = ("privacy_section",)


# Each strip returns a stripped copy and never changes what it was given: a
# route may return a cached report that later reads still use. Only the
# containers that lose a field are copied, so a large response is not.


def _without(mapping: Any, keys: Iterable[str]) -> Any:
    if not isinstance(mapping, dict) or not any(key in mapping for key in keys):
        return mapping
    keys = set(keys)
    return {key: value for key, value in mapping.items() if key not in keys}


def _with_child(container: Any, key: str, strip: Callable[[Any], Any]) -> Any:
    """The container, with its `key` child replaced by `strip(child)` if that changed it."""
    if not isinstance(container, dict) or key not in container:
        return container
    child = container[key]
    stripped = strip(child)
    if stripped is child:
        return container
    copied = dict(container)
    copied[key] = stripped
    return copied


def _decision_copy(scoring: Any) -> Dict[str, Any]:
    if not isinstance(scoring, dict):
        return {}
    return {key: scoring[key] for key in SCORING_KEPT if key in scoring}


def _strip_scoring(container: Any, *, keep_decision: bool) -> Any:
    if not isinstance(container, dict) or "scoring_v2" not in container:
        return container
    kept = _decision_copy(container["scoring_v2"]) if keep_decision else {}
    copied = dict(container)
    if kept:
        copied["scoring_v2"] = kept
    else:
        copied.pop("scoring_v2")
    return copied


def _served_notes(notes: Any) -> Any:
    """The notes of a package without those of the data-flow rules on trial."""
    if not isinstance(notes, list) or not any(trial_run.is_note(note) for note in notes):
        return notes
    return [note for note in notes if not trial_run.is_note(note)]


def _strip_sast(sast: Any) -> Any:
    """The code scan's result, in a report or in the bundle's signals."""
    sast = _without(sast, STORED_ONLY_SAST_FIELDS)
    return _with_child(sast, "flow_coverage", lambda c: _without(c, STORED_ONLY_FLOW_FIELDS))


def strip_bundle(bundle: Any, *, keep_decision: bool = True) -> Any:
    """A governance bundle, as served inside a report or the enforcement bundle."""
    if not isinstance(bundle, dict):
        return bundle
    bundle = _strip_scoring(bundle, keep_decision=keep_decision)
    bundle = _with_child(bundle, "decision", lambda d: _without(d, BUNDLE_DECISION_FIELDS))
    bundle = _with_child(bundle, "signal_pack", lambda pack: _with_child(pack, "sast", _strip_sast))
    bundle = _with_child(bundle, "store_listing", lambda listing: _without(listing, STORED_ONLY_LISTING_FIELDS))
    bundle = _with_child(bundle, "facts", lambda f: _with_child(f, "package_notes", _served_notes))
    return _with_child(
        bundle,
        "facts",
        lambda facts: _with_child(
            facts, "security_findings", lambda f: _without(f, SECURITY_FINDINGS_FIELDS)
        ),
    )


def strip_report_view_model(report: Any) -> Any:
    """A report view model: its scorecard, highlights and executive summary."""
    report = _with_child(report, "scorecard", lambda c: _without(c, SCORECARD_FIELDS))
    report = _with_child(report, "highlights", lambda h: _without(h, ("why_this_score",)))
    return _with_child(
        report,
        "raw",
        lambda raw: _with_child(
            raw, "executive_summary", lambda e: _without(e, EXECUTIVE_SUMMARY_FIELDS)
        ),
    )


def _strip_summary(summary: Any) -> Any:
    summary = _without(summary, REPORT_FIELDS)
    summary = _strip_scoring(summary, keep_decision=True)
    summary = _with_child(summary, "governance_bundle", strip_bundle)
    return _with_child(summary, "report_view_model", strip_report_view_model)


def strip_report(payload: Any) -> Any:
    """One served report row, stripped, without provider errors."""
    if not isinstance(payload, dict):
        return payload
    payload = _scrub_provider_errors(payload)
    payload = _without(payload, REPORT_FIELDS + STORED_ONLY_FIELDS)
    payload = _strip_scoring(payload, keep_decision=True)
    payload = _with_child(payload, "sast_results", _strip_sast)
    payload = _with_child(
        payload, "risk_and_signals", lambda r: _without(r, RISK_AND_SIGNALS_FIELDS)
    )
    payload = _with_child(payload, "report_view_model", strip_report_view_model)
    payload = _with_child(payload, "governance_bundle", strip_bundle)
    return _with_child(payload, "summary", _strip_summary)


def strip_rows(response: Any, key: str) -> Any:
    """A list response: each row under `key` stripped."""
    return _with_child(
        response,
        key,
        lambda rows: [strip_report(row) for row in rows] if isinstance(rows, list) else rows,
    )


def strip_batch(response: Any) -> Any:
    """A batch response: reports keyed by extension id."""
    if not isinstance(response, dict):
        return response
    return {key: strip_report(row) for key, row in response.items()}


def strip_enforcement(response: Any) -> Any:
    """The enforcement bundle response, without provider errors: `bundle.scoring_v2`
    goes as a whole."""
    response = _scrub_provider_errors(response)
    return _with_child(response, "bundle", lambda b: strip_bundle(b, keep_decision=False))


def strip_statistics(stats: Any) -> Any:
    """The statistics response: its score figures go."""
    return _without(stats, STATISTICS_FIELDS)
