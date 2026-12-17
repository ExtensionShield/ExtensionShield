"""Each analyzer leaves one record of its run, and no run is stopped.

The records say how a run ended. They never change what the analyzers return:
a slow analyzer is recorded as late and its result is used, and one that raises
gives None, as it always has.
"""

import io
import json
import time
import zipfile

import pytest

from extension_shield.core import analyzer_runs
from extension_shield.core.analyzers import chromestats, sast
from extension_shield.core.extension_analyzer import ExtensionAnalyzer
from extension_shield.core.manifest_reader import read_manifest
from tests.provider_stub import sample_package

KEYS = [analyzer.key for analyzer in analyzer_runs.ANALYZERS]
IDS = ["manifest.permissions", "semgrep.bundled", "entropy", "chrome_stats"]
FIELDS = {
    "analyzer_id", "result_key", "method", "outcome", "reason", "error", "scope",
    "duration_ms", "soft_deadline_ms", "late",
}  # fmt: skip
SECRET = "/srv/private/path-in-the-message"


class _Returns:
    """Stands in for an analyzer: waits, then returns ``result`` or raises it."""

    def __init__(self, result, wait=0.0):
        self.result, self.wait, self.finished = result, wait, False

    def analyze(self, **_kwargs):
        time.sleep(self.wait)
        self.finished = True
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def _runner(**stand_ins):
    """The real runner with every analyzer replaced: quick ones unless named."""
    runner = ExtensionAnalyzer(extension_dir="unused", manifest={"permissions": []}, metadata=None)
    for key in KEYS:
        name = key.replace("_analysis", "_analyzer")
        setattr(runner, name, stand_ins.get(key, _Returns({"quick": True})))
    return runner


def _by_key(runs):
    return {run["result_key"]: run for run in runs}


def _is_one_per_analyzer(runs):
    return [run["analyzer_id"] for run in runs] == IDS and all(set(run) == FIELDS for run in runs)


# --- the runner --------------------------------------------------------------------


def test_a_slow_analyzer_is_recorded_as_late_and_its_result_is_used(monkeypatch):
    monkeypatch.setattr(analyzer_runs, "SOFT_DEADLINE_SECONDS", 0.05)
    found = {"files_analyzed": 1, "files_skipped": 0, "file_results": [{}], "obfuscated_files": 1}
    slow = _Returns(found, wait=0.2)
    runner = _runner(entropy_analysis=slow)

    results = runner.analyze()

    # It was waited for and its result is the one the scan uses.
    assert slow.finished and results["entropy_analysis"] is found
    late = _by_key(runner.runs)["entropy_analysis"]
    assert late["late"] is True and late["duration_ms"] >= 200 and late["soft_deadline_ms"] == 50
    assert (late["outcome"], late["error"]) == ("match", None)
    assert [run["late"] for run in runner.runs if run is not late] == [False, False, False]
    assert _is_one_per_analyzer(runner.runs)


def test_an_analyzer_that_raises_is_recorded_as_a_crash():
    runner = _runner(javascript_analysis=_Returns(RuntimeError(f"cannot read {SECRET}")))

    results = runner.analyze()

    assert results["javascript_analysis"] is None
    crash = _by_key(runner.runs)["javascript_analysis"]
    assert crash["outcome"] == "error" and crash["reason"] == "exception"
    assert crash["error"] == {"class": "crash", "ended": "returned", "exception": "RuntimeError"}
    # The record names the exception's type and never its message.
    assert SECRET not in json.dumps(runner.runs)
    # The others still report, and each has its own record.
    assert [results[key] for key in KEYS if key != "javascript_analysis"] == [{"quick": True}] * 3
    assert _is_one_per_analyzer(runner.runs)


@pytest.mark.parametrize(
    "failing", [(), ("entropy_analysis",), tuple(KEYS)], ids=["none", "one", "all"]
)
def test_every_analyzer_writes_exactly_one_record(failing):
    runner = _runner(**{key: _Returns(ValueError("x")) for key in failing})

    results = runner.analyze()

    assert set(results) == set(KEYS)
    assert _is_one_per_analyzer(runner.runs)
    errors = {run["result_key"] for run in runner.runs if run["outcome"] == "error"}
    assert errors == set(failing)


def test_a_result_the_recorder_cannot_read_is_still_used(monkeypatch):
    def broken(*_args):
        raise KeyError("shape")

    monkeypatch.setitem(analyzer_runs._DESCRIBE, "entropy_analysis", broken)
    runner = _runner()

    assert runner.analyze()["entropy_analysis"] == {"quick": True}
    unread = _by_key(runner.runs)["entropy_analysis"]
    assert (unread["outcome"], unread["reason"]) == ("error", "unreadable_result")
    assert _is_one_per_analyzer(runner.runs)


def test_a_real_scan_of_the_sample_package(tmp_path, monkeypatch):
    monkeypatch.delenv("CHROMESTATS_API_KEY", raising=False)
    zipfile.ZipFile(io.BytesIO(sample_package())).extractall(tmp_path)
    runner = ExtensionAnalyzer(
        str(tmp_path), read_manifest(str(tmp_path)), {"extension_id": "a" * 32}
    )

    results = runner.analyze()

    assert _is_one_per_analyzer(runner.runs)
    runs = _by_key(runner.runs)
    assert runs["permissions_analysis"]["outcome"] == "match"
    assert runs["permissions_analysis"]["scope"] == {
        "unit": "manifest",
        "expected": 1,
        "analyzed": 1,
        "unaccounted": 0,
    }
    # The code scan's scope is its own coverage record.
    coverage = results["javascript_analysis"]["coverage"]
    assert coverage["state"] == "complete"
    assert runs["javascript_analysis"]["outcome"] == "match"
    assert runs["javascript_analysis"]["scope"] == {
        "unit": "file",
        "expected": coverage["code_files"],
        "analyzed": coverage["analyzed_files"],
        "unaccounted": coverage["unanalyzed_files"],
    }
    assert runs["entropy_analysis"]["outcome"] == "no_match"
    assert (runs["chromestats_analysis"]["outcome"], runs["chromestats_analysis"]["reason"]) == (
        "skipped",
        "not_configured",
    )
    assert all(run["duration_ms"] >= 0 and run["late"] is False for run in runner.runs)


# --- what a result says about its run ----------------------------------------------

MANIFEST = {"permissions": ["tabs"]}
COVERAGE = {"state": "partial", "code_files": 5, "analyzed_files": 3, "unanalyzed_files": 2}
PARTIAL = {"unit": "file", "expected": 5, "analyzed": 3, "unaccounted": 2}
WITH_ID = {"extension_id": "a" * 32}

DESCRIBED = [
    # (analyzer, result, manifest, metadata) → (outcome, reason, error)
    ("permissions_analysis", {"permissions_details": {"tabs": {}}}, MANIFEST, None, ("match", None, None)),
    ("permissions_analysis", {"permissions_details": None}, {"host_permissions": ["<all_urls>"]}, None, ("match", None, None)),
    ("permissions_analysis", {"screenshot_capture_analysis": {"detected": True}}, {}, None, ("match", None, None)),
    ("permissions_analysis", {"permissions_details": None}, {}, None, ("no_match", None, None)),
    ("permissions_analysis", None, None, None, ("not_attempted", "no_manifest", None)),
    ("permissions_analysis", None, MANIFEST, None, ("error", "no_result", ("invalid_output", "returned"))),
    ("javascript_analysis", {"sast_findings": {"a.js": [{}]}, "coverage": COVERAGE}, MANIFEST, None, ("match", None, None)),
    ("javascript_analysis", {"sast_findings": {"a.js": []}, "coverage": COVERAGE}, MANIFEST, None, ("no_match", None, None)),
    ("javascript_analysis", {"sast_findings": {}, "coverage": {**COVERAGE, "state": "not_analyzed"}}, MANIFEST, None, ("skipped", "no_file_analyzed", None)),
    ("javascript_analysis", {"sast_findings": {}, "scan_error": True, "scan_error_detail": "batch scan timed out after 80s", "coverage": COVERAGE}, MANIFEST, None, ("error", "scan_failed", ("timeout", "killed"))),
    ("javascript_analysis", {"sast_findings": {}, "scan_error": True, "scan_error_detail": "Semgrep executable unavailable", "coverage": COVERAGE}, MANIFEST, None, ("error", "scan_failed", ("tool_missing", "returned"))),
    ("javascript_analysis", None, None, None, ("not_attempted", "no_manifest", None)),
    ("entropy_analysis", {"file_results": [{}, {}], "files_skipped": 1, "suspicious_files": 1}, None, None, ("match", None, None)),
    ("entropy_analysis", {"file_results": [], "files_skipped": 0}, None, None, ("no_match", None, None)),
    ("entropy_analysis", None, None, None, ("error", "no_result", ("invalid_output", "returned"))),
    ("chromestats_analysis", {"enabled": True, "total_risk_score": 4, "risk_indicators": ["x"]}, None, WITH_ID, ("match", None, None)),
    ("chromestats_analysis", {"enabled": True, "total_risk_score": 0, "risk_indicators": []}, None, WITH_ID, ("no_match", None, None)),
    ("chromestats_analysis", {"enabled": False, "message": "disabled"}, None, WITH_ID, ("skipped", "not_configured", None)),
    ("chromestats_analysis", {"enabled": False, "error": "Extension ID required"}, None, {}, ("not_attempted", "no_extension_id", None)),
    ("chromestats_analysis", {"enabled": False, "error": "Failed to fetch Chrome Stats data"}, None, WITH_ID, ("error", "lookup_failed", ("crash", "returned"))),
    ("chromestats_analysis", {"enabled": False, "error": chromestats.NO_RISK_EVIDENCE}, None, WITH_ID, ("error", "no_risk_assessment", ("invalid_output", "returned"))),
    ("chromestats_analysis", "not a result", None, WITH_ID, ("error", "no_result", ("invalid_output", "returned"))),
]  # fmt: skip


@pytest.mark.parametrize("key, result, manifest, metadata, expected", DESCRIBED)
def test_a_result_is_described_by_its_own_content(key, result, manifest, metadata, expected):
    run = analyzer_runs.describe(key, result, manifest, metadata, seconds=1.5)

    outcome, reason, error = expected
    assert (run["outcome"], run["reason"]) == (outcome, reason)
    assert run["error"] == (error and {"class": error[0], "ended": error[1]})
    assert set(run) == FIELDS and run["duration_ms"] == 1500 and run["late"] is False


def test_scope_says_how_much_was_read():
    partial = {"sast_findings": {}, "coverage": COVERAGE}
    assert analyzer_runs.describe("javascript_analysis", partial, MANIFEST)["scope"] == PARTIAL
    # A failed code scan keeps the scope its coverage record gives.
    failed = {**partial, "scan_error": True, "scan_error_detail": "Semgrep exited with status 2"}
    assert analyzer_runs.describe("javascript_analysis", failed, MANIFEST)["scope"] == PARTIAL

    # Entropy leaves out library files by name and cannot read some files.
    entropy = {"file_results": [{}, {"error": "unreadable"}, {}], "files_skipped": 4}
    assert analyzer_runs.describe("entropy_analysis", entropy)["scope"] == {
        "unit": "file", "expected": 7, "analyzed": 2, "unaccounted": 5,
    }  # fmt: skip

    looked_up = {"enabled": True, "total_risk_score": 0}
    assert analyzer_runs.describe("chromestats_analysis", looked_up, None, WITH_ID)["scope"] == {
        "unit": "extension", "expected": 1, "analyzed": 1, "unaccounted": 0,
    }  # fmt: skip
    off = {"enabled": False, "message": "disabled"}
    assert analyzer_runs.describe("chromestats_analysis", off)["scope"]["unaccounted"] == 1


SAST_FAILURES = [
    ("batch scan timed out after 75s", "timeout", "killed"),
    ("semgrep executable not found", "tool_missing", "returned"),
    ("Semgrep executable unavailable", "tool_missing", "returned"),
    ("Bundled Semgrep rules are missing", "tool_missing", "returned"),
    ("Bundled Semgrep rules could not be read", "tool_missing", "returned"),
    ("Bundled Semgrep rules are invalid", "tool_missing", "returned"),
    ("Semgrep returned no valid findings document", "invalid_output", "returned"),
    ("Semgrep returned invalid evidence", "invalid_output", "returned"),
    ("Semgrep did not analyze every requested file", "invalid_output", "returned"),
    ("Manifest contains invalid script references", "invalid_input", "returned"),
    ("Semgrep exited with status 2", "crash", "returned"),
    ("Semgrep reported scan errors", "crash", "returned"),
    ("parallel batch scan failed: boom", "crash", "returned"),
    ("Sequential Semgrep scan failed", "crash", "returned"),
    ("SAST scan failed", "crash", "returned"),
    (None, "crash", "returned"),
]


@pytest.mark.parametrize("detail, name, ended", SAST_FAILURES)
def test_each_code_scan_failure_has_a_class(detail, name, ended):
    assert sast.error_class(detail) == (name, ended)
    assert name in analyzer_runs.ERROR_CLASSES and ended in analyzer_runs.ENDINGS


# --- one for each analyzer, whatever happened ---------------------------------------


def test_one_per_analyzer_keeps_the_first_record_of_each_and_fills_the_rest():
    semgrep = analyzer_runs.describe("javascript_analysis", {"sast_findings": {}})
    again = analyzer_runs.describe("javascript_analysis", None, None)
    unknown = {**semgrep, "result_key": "another_analysis", "analyzer_id": "another"}

    runs = analyzer_runs.one_per_analyzer([unknown, semgrep, again, "noise", None])

    assert _is_one_per_analyzer(runs)
    assert runs[1] is semgrep
    for run in (runs[0], runs[2], runs[3]):
        assert (run["outcome"], run["reason"], run["duration_ms"]) == (
            "not_attempted",
            "no_record",
            None,
        )


@pytest.mark.parametrize("recorded", [None, [], "runs", object()])
@pytest.mark.parametrize(
    "step_error, reason",
    [("limit", "analysis_step_rate_limited"), ("crash", "analysis_step_failed")],
)
def test_a_failed_step_gives_every_analyzer_the_steps_failure(recorded, step_error, reason):
    runs = analyzer_runs.one_per_analyzer(recorded, step_error=step_error)

    assert _is_one_per_analyzer(runs)
    for run in runs:
        assert (run["outcome"], run["reason"]) == ("error", reason)
        assert run["error"] == {"class": step_error, "ended": None}
        assert run["duration_ms"] is None and run["late"] is False


def test_a_record_uses_only_the_named_outcomes_and_classes():
    analyzer = analyzer_runs.ANALYZERS[0]
    assert analyzer_runs.OUTCOMES == (
        "match", "no_match", "verified_negative", "skipped", "error", "not_attempted",
    )  # fmt: skip
    with pytest.raises(ValueError):
        analyzer_runs.record(analyzer, "clean")
    with pytest.raises(ValueError):
        analyzer_runs.record(analyzer, "error", error_class="slow")
    with pytest.raises(ValueError):
        analyzer_runs.record(analyzer, "error", error_class="timeout", ended="stopped")
    # A class is kept only for an error.
    assert analyzer_runs.record(analyzer, "no_match", error_class="crash")["error"] is None
