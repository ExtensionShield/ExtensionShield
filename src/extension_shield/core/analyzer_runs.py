"""One record for each analyzer's run in a scan.

A record says how a run ended: its outcome, the reason when it gave no result,
how much of its subject it read, and how long it took. Outcomes are the typed
outcomes of ADR 0005 §4.3; the field names follow ADR 0006 §3.

The records are reported and stored with the scan (``analyzer_runs``). Nothing
that decides reads them: findings, coverage and the verdict still come from the
analyzer results, as before. No run is stopped here either. An analyzer that
takes longer than the soft deadline is recorded as late and its result is used.
"""

import logging
import time
from dataclasses import dataclass
from typing import Any, Callable, Dict, List, Optional, Tuple

from extension_shield.core.analyzers import chromestats, sast
from extension_shield.utils import log_safety

logger = logging.getLogger(__name__)

OUTCOMES = ("match", "no_match", "verified_negative", "skipped", "error", "not_attempted")
# Why a run failed. ``invalid_input`` is the package's own fault: its manifest
# names a script that cannot be resolved inside the package.
ERROR_CLASSES = ("timeout", "crash", "tool_missing", "invalid_output", "invalid_input", "limit")
# How the work of a failed run ended: it came back by itself (returned or
# raised), its process was killed, or nobody waited for it any longer.
ENDINGS = ("returned", "killed", "abandoned")

# A run that takes longer is recorded as late. It is not stopped.
SOFT_DEADLINE_SECONDS = 30


@dataclass(frozen=True)
class Analyzer:
    """An analyzer as the records name it. ``key`` is its key in the analyzer results."""

    key: str
    analyzer_id: str
    method: str
    unit: str


ANALYZERS = (
    Analyzer("permissions_analysis", "manifest.permissions", "declaration", "manifest"),
    Analyzer("javascript_analysis", "semgrep.bundled", "pattern", "file"),
    Analyzer("entropy_analysis", "entropy", "pattern", "file"),
    Analyzer("chromestats_analysis", "chrome_stats", "lookup", "extension"),
)
_BY_KEY = {analyzer.key: analyzer for analyzer in ANALYZERS}


def _scope(
    unit: str, expected: Optional[int], analyzed: Optional[int], unaccounted: Optional[int]
) -> Dict:
    return {"unit": unit, "expected": expected, "analyzed": analyzed, "unaccounted": unaccounted}


def _whole(unit: str, read: bool) -> Dict:
    """Scope of an analyzer whose subject is one thing: read, or not."""
    return _scope(unit, 1, 1 if read else 0, 0 if read else 1)


def _count(value: Any) -> Optional[int]:
    whole = isinstance(value, int) and not isinstance(value, bool)
    return value if whole and value >= 0 else None


def record(
    analyzer: Analyzer,
    outcome: str,
    *,
    reason: Optional[str] = None,
    error_class: Optional[str] = None,
    ended: Optional[str] = None,
    exception: Optional[str] = None,
    scope: Optional[Dict] = None,
    seconds: Optional[float] = None,
) -> Dict[str, Any]:
    """One run as it is stored. ``error`` is set only for the outcome ``error``."""
    if outcome not in OUTCOMES:
        raise ValueError(f"unknown outcome {outcome!r}")
    error = None
    if outcome == "error":
        if error_class not in ERROR_CLASSES or ended not in (None, *ENDINGS):
            raise ValueError(f"unknown error class {error_class!r} or ending {ended!r}")
        error = {"class": error_class, "ended": ended}
        if exception:
            error["exception"] = exception
    duration_ms = None if seconds is None else int(round(seconds * 1000))
    return {
        "analyzer_id": analyzer.analyzer_id,
        "result_key": analyzer.key,
        "method": analyzer.method,
        "outcome": outcome,
        "reason": reason,
        "error": error,
        "scope": scope or _scope(analyzer.unit, None, None, None),
        "duration_ms": duration_ms,
        "soft_deadline_ms": int(round(SOFT_DEADLINE_SECONDS * 1000)),
        "late": seconds is not None and seconds > SOFT_DEADLINE_SECONDS,
    }


# --- what each analyzer's result says about its run --------------------------------


def _permissions(result: Any, manifest: Any, _metadata: Any) -> Dict:
    if result is None:
        if manifest is None:
            return {
                "outcome": "not_attempted",
                "reason": "no_manifest",
                "scope": _whole("manifest", False),
            }
        return _no_result("manifest")
    capture = result.get("screenshot_capture_analysis")
    found = (
        bool(result.get("permissions_details"))
        or bool((manifest or {}).get("host_permissions"))
        or (isinstance(capture, dict) and bool(capture.get("detected")))
    )
    return {"outcome": "match" if found else "no_match", "scope": _whole("manifest", True)}


def _javascript(result: Any, manifest: Any, _metadata: Any) -> Dict:
    if result is None:
        if manifest is None:
            return {"outcome": "not_attempted", "reason": "no_manifest"}
        return _no_result("file")
    coverage = result.get("coverage") if isinstance(result.get("coverage"), dict) else {}
    scope = _scope(
        "file",
        _count(coverage.get("code_files")),
        _count(coverage.get("analyzed_files")),
        _count(coverage.get("unanalyzed_files")),
    )
    if result.get("scan_error"):
        error_class, ended = sast.error_class(result.get("scan_error_detail"))
        return {
            "outcome": "error",
            "reason": "scan_failed",
            "error_class": error_class,
            "ended": ended,
            "scope": scope,
        }
    if coverage.get("state") == "not_analyzed":
        return {"outcome": "skipped", "reason": "no_file_analyzed", "scope": scope}
    findings = result.get("sast_findings")
    found = isinstance(findings, dict) and any(findings.values())
    return {"outcome": "match" if found else "no_match", "scope": scope}


def _entropy(result: Any, _manifest: Any, _metadata: Any) -> Dict:
    if result is None:
        return _no_result("file")
    files = result.get("file_results") if isinstance(result.get("file_results"), list) else []
    unread = sum(1 for item in files if isinstance(item, dict) and "error" in item)
    skipped = _count(result.get("files_skipped")) or 0
    scope = _scope("file", len(files) + skipped, len(files) - unread, skipped + unread)
    found = bool(result.get("obfuscated_files")) or bool(result.get("suspicious_files"))
    return {"outcome": "match" if found else "no_match", "scope": scope}


def _chromestats(result: Any, _manifest: Any, metadata: Any) -> Dict:
    if result is None:
        return _no_result("extension")
    if result.get("enabled"):
        found = bool(result.get("total_risk_score")) or bool(result.get("risk_indicators"))
        return {"outcome": "match" if found else "no_match", "scope": _whole("extension", True)}
    scope = _whole("extension", False)
    if "error" not in result:
        return {"outcome": "skipped", "reason": "not_configured", "scope": scope}
    if not metadata or "extension_id" not in metadata:
        return {"outcome": "not_attempted", "reason": "no_extension_id", "scope": scope}
    if result.get("error") == chromestats.NO_RISK_EVIDENCE:
        # The provider answered with a record that holds no assessment.
        failure = {"reason": "no_risk_assessment", "error_class": "invalid_output"}
    else:
        failure = {"reason": "lookup_failed", "error_class": "crash"}
    return {"outcome": "error", "ended": "returned", "scope": scope, **failure}


def _no_result(unit: str) -> Dict:
    """An analyzer came back with nothing where a result was due."""
    return {
        "outcome": "error",
        "reason": "no_result",
        "error_class": "invalid_output",
        "ended": "returned",
        "scope": _scope(unit, None, 0, None),
    }


_DESCRIBE: Dict[str, Callable[[Any, Any, Any], Dict]] = {
    "permissions_analysis": _permissions,
    "javascript_analysis": _javascript,
    "entropy_analysis": _entropy,
    "chromestats_analysis": _chromestats,
}


def describe(
    key: str,
    result: Any,
    manifest: Any = None,
    metadata: Any = None,
    seconds: Optional[float] = None,
) -> Dict:
    """The record for a run that came back with ``result``."""
    analyzer = _BY_KEY[key]
    if result is not None and not isinstance(result, dict):
        return record(analyzer, **_no_result(analyzer.unit), seconds=seconds)
    return record(analyzer, **_DESCRIBE[key](result, manifest, metadata), seconds=seconds)


# --- running -----------------------------------------------------------------------


def run(key: str, analyzer: Any, kwargs: Dict[str, Any]) -> Tuple[Optional[Dict], Dict]:
    """Run one analyzer and time it: (its result, its record).

    An analyzer that raises gives None, as it always has, and a ``crash`` record.
    """
    spec = _BY_KEY[key]
    started = time.monotonic()
    try:
        result = analyzer.analyze(**kwargs)
    except Exception as exc:
        seconds = time.monotonic() - started
        logger.warning("Analyzer %s failed: %s", key, log_safety.describe(exc))
        failed = record(
            spec,
            "error",
            reason="exception",
            error_class="crash",
            ended="returned",
            exception=type(exc).__name__,
            seconds=seconds,
        )
        return None, failed
    seconds = time.monotonic() - started
    if seconds > SOFT_DEADLINE_SECONDS:
        logger.warning(
            "Analyzer %s took %.1fs, past its soft deadline of %ds; its result is used",
            key,
            seconds,
            SOFT_DEADLINE_SECONDS,
        )
    try:
        described = describe(key, result, kwargs.get("manifest"), kwargs.get("metadata"), seconds)
    except Exception:
        # The result is used whatever the record says; a record must not cost a scan.
        logger.warning("No run record could be made for %s", key, exc_info=True)
        described = record(
            spec, **{**_no_result(spec.unit), "reason": "unreadable_result"}, seconds=seconds
        )
    return result, described


def _step_failed(analyzer: Analyzer, error_class: str, reason: str) -> Dict:
    return record(analyzer, "error", reason=reason, error_class=error_class)


def one_per_analyzer(
    recorded: Any, *, step_error: Optional[str] = None, reason: str = "no_record"
) -> List[Dict]:
    """Exactly one record for each analyzer, in a fixed order.

    ``recorded`` is what the analyzers wrote. An analyzer without a record gets
    one: an ``error`` of class ``step_error`` when the analysis step itself
    failed before the analyzer could report, otherwise ``not_attempted`` with
    ``reason``.
    """
    kept: Dict[str, Dict] = {}
    if isinstance(recorded, list):
        for item in recorded:
            key = item.get("result_key") if isinstance(item, dict) else None
            if key in _BY_KEY and key not in kept:
                kept[key] = item
    runs = []
    for analyzer in ANALYZERS:
        if analyzer.key in kept:
            runs.append(kept[analyzer.key])
        elif step_error == "limit":
            runs.append(_step_failed(analyzer, "limit", "analysis_step_rate_limited"))
        elif step_error:
            runs.append(_step_failed(analyzer, step_error, "analysis_step_failed"))
        else:
            runs.append(record(analyzer, "not_attempted", reason=reason))
    return runs


def not_reached() -> List[Dict]:
    """The records of a scan that ended before its analyzers were started."""
    return one_per_analyzer(None, reason="scan_ended_first")
