"""The scan records which rule ran out of time on which file.

The record is apart from coverage, for the bundled rules and for the data-flow
rules each. Nothing that decides reads it.
"""

import json
import subprocess
from collections import Counter
from pathlib import Path

import pytest

from extension_shield.api.retired_score_fields import strip_report
from extension_shield.core.analyzers import sast
from extension_shield.core.analyzers.sast import (
    BUNDLED_RULES_PATH,
    COVERAGE_EXAMPLE_LIMIT,
    FLOW_RULES_PATH,
    JavaScriptAnalyzer,
)
from tests.rules import code_map
from tests.rules.crafted_scan import analyzer_output, raw_finding, scan

# Any three bundled rules and any trace rule: the record is the same for all.
ONE, TWO, THREE = sorted(i for i, rule in code_map.code_rules().items() if rule["file"] == "code")[:3]
TRACE = min(i for i, rule in code_map.code_rules().items() if rule["file"] == "flow")
NONE = {"timeouts": 0, "files": 0, "by_rule": {}, "examples": []}


def _entry(path, rule_id, kind="Timeout"):
    """An error entry as Semgrep 1.182 writes it."""
    entry = {"code": 2, "level": "warn", "type": kind, "path": path, "message": f"{kind} at {path}"}
    return {**entry, "rule_id": rule_id} if rule_id else entry


def _semgrep(monkeypatch, timeouts, prefix=""):
    """Stand in for Semgrep: `timeouts` is {rule file: {file name: [rule id]}}."""

    def run(command, **_):
        config = command[command.index("--config") + 1]
        targets = command[command.index("0") + 1:]
        errors = [
            _entry(path, rule and prefix + rule)
            for path in targets
            for rule in timeouts.get(config, {}).get(Path(path).name, [])
        ]
        report = {"results": [], "errors": errors, "paths": {"scanned": targets}}
        return subprocess.CompletedProcess(command, 0, stdout=json.dumps(report), stderr="")

    monkeypatch.setattr(JavaScriptAnalyzer, "_resolve_semgrep_executable", staticmethod(lambda: "semgrep"))
    monkeypatch.setattr(JavaScriptAnalyzer, "_is_semgrep_installed", staticmethod(lambda: True))
    monkeypatch.setattr(sast.subprocess, "run", run)


def _analyze(root, files, scanning=None):
    for name in files:
        (root / name).write_text("1;")
    analyzer = JavaScriptAnalyzer()
    analyzer.sast_config = {**analyzer.sast_config, "scanning": scanning or {}}
    manifest = {"manifest_version": 3, "content_scripts": [{"js": sorted(files)}]}
    return analyzer.analyze(str(root), manifest=manifest)


@pytest.mark.parametrize("prefix", ["", "src.extension_shield.config."])
@pytest.mark.parametrize(
    "scanning",
    [{}, {"parallel_enabled": False}, {"parallel_enabled": False, "batch_enabled": False}],
    ids=["side by side", "one batch", "file by file"],
)
def test_each_rule_that_ran_out_of_time_is_recorded_with_its_file(monkeypatch, tmp_path, scanning, prefix):
    ran_out = {"a.js": [THREE, ONE, TWO], "c.js": [TWO]}
    _semgrep(monkeypatch, {str(BUNDLED_RULES_PATH): ran_out}, prefix)
    result = _analyze(tmp_path, ["a.js", "b.js", "c.js", "d.js", "e.js", "f.js"], scanning)

    assert result["rule_timeouts"]["code"] == {
        "timeouts": 4,
        "files": 2,
        "by_rule": {ONE: 1, TWO: 2, THREE: 1},
        "examples": [{"file": "a.js", "rules": [ONE, TWO, THREE]}, {"file": "c.js", "rules": [TWO]}],
    }
    # Coverage says what it said before.
    coverage = result["coverage"]
    assert (coverage["state"], coverage["unanalyzed_examples"]) == ("partial", ["a.js", "c.js"])
    assert coverage["skipped_files"] == [
        {"file": name, "reason": "Semgrep did not finish this file (Timeout)"} for name in ("a.js", "c.js")
    ]


def test_the_two_runs_are_kept_apart(monkeypatch, tmp_path):
    _semgrep(
        monkeypatch,
        {str(BUNDLED_RULES_PATH): {"a.js": [TWO]}, str(FLOW_RULES_PATH): {"b.js": [TRACE]}},
    )
    result = _analyze(tmp_path, ["a.js", "b.js"])

    recorded = result["rule_timeouts"]
    assert recorded["code"]["examples"] == [{"file": "a.js", "rules": [TWO]}]
    assert recorded["flow"]["examples"] == [{"file": "b.js", "rules": [TRACE]}]
    # A trace rule that ran out of time leaves the main coverage alone, and is
    # not named in the coverage of its own run.
    assert result["coverage"]["unanalyzed_examples"] == ["a.js"]
    assert result["flow_coverage"] == {
        "ran": True, "files": 2, "incomplete": ["b.js"], "too_large": [], "error": None,
    }


def test_a_scan_that_finished_records_zero(monkeypatch, tmp_path):
    _semgrep(monkeypatch, {})
    assert _analyze(tmp_path, ["a.js"])["rule_timeouts"] == {"code": NONE, "flow": NONE}


def test_a_trace_that_did_not_run_has_no_record(monkeypatch, tmp_path):
    _semgrep(monkeypatch, {})
    result = _analyze(tmp_path, ["a.js"], {"flow_rules_enabled": False})
    assert result["rule_timeouts"] == {"code": NONE, "flow": None}


def test_every_timeout_is_counted_and_a_few_files_are_named(monkeypatch, tmp_path):
    files = [f"s{number:02}.js" for number in range(COVERAGE_EXAMPLE_LIMIT + 5)]
    _semgrep(monkeypatch, {str(BUNDLED_RULES_PATH): {name: [ONE, TWO] for name in files}})
    recorded = _analyze(tmp_path, files)["rule_timeouts"]["code"]

    assert (recorded["timeouts"], recorded["files"]) == (2 * len(files), len(files))
    assert recorded["by_rule"] == Counter({ONE: len(files), TWO: len(files)})
    assert [item["file"] for item in recorded["examples"]] == files[:COVERAGE_EXAMPLE_LIMIT]


def test_only_a_rule_that_ran_out_of_time_is_recorded():
    """Not a file read in part, and not a timeout that names no rule."""
    errors = [
        _entry("/pkg/a.js", ONE, kind="Out of memory"),
        _entry("/pkg/b.js", None),
        {**_entry("/pkg/c.js", TWO), "type": ["PartialParsing", []]},
        {**_entry("/pkg/d.js", TWO), "type": ["Timeout", []]},
        _entry("/pkg/d.js", "no.rule.of.ours"),
    ]
    files = ["/pkg/a.js", "/pkg/b.js", "/pkg/c.js", "/pkg/d.js"]
    report = {"results": [], "errors": errors, "paths": {"scanned": files}}
    evidence = JavaScriptAnalyzer._decode_semgrep_result(
        subprocess.CompletedProcess([], 0, stdout=json.dumps(report)), files, None, frozenset({TWO, ONE})
    )

    assert set(evidence["incomplete"]) == set(files)
    assert evidence["timeouts"] == {"/pkg/d.js": {TWO, "no.rule.of.ours"}}


RECORD = {
    "code": {"timeouts": 1, "files": 1, "by_rule": {TWO: 1}, "examples": [{"file": "a.js", "rules": [TWO]}]},
    "flow": NONE,
}


def test_the_record_moves_nothing_that_is_decided():
    javascript = analyzer_output([raw_finding(ONE)])
    with_record = scan(javascript={**javascript, "rule_timeouts": RECORD})
    without = scan(javascript=javascript)

    assert with_record.bundle["decision"] == without.bundle["decision"]
    assert with_record.bundle["signal_pack"]["sast"] == without.bundle["signal_pack"]["sast"]
    for part, value in with_record.bundle.items():
        assert "rule_timeouts" not in json.dumps(value, default=str), part


def test_a_served_report_leaves_the_record_out():
    stored = {"sast_results": {**analyzer_output(), "rule_timeouts": RECORD}}
    served = strip_report(stored)
    assert served["sast_results"] == analyzer_output()
    assert stored["sast_results"]["rule_timeouts"] == RECORD
