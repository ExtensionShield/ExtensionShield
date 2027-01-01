"""The scan records which rule ran out of time on which file.

The record is apart from coverage, for the bundled rules and for the data-flow
rules each, and for each of Semgrep's two kinds: a rule's time for the whole file,
and its time for one function (a fixpoint timeout). Nothing that decides reads it.
"""

import json
import subprocess
from collections import Counter
from pathlib import Path

import pytest

from extension_shield.api.retired_score_fields import strip_report
from extension_shield.core.analyzers import sast
from extension_shield.core.analyzers.rule_timeouts import FIXPOINT, MAX_EXAMPLES, TIMEOUT
from extension_shield.core.analyzers.sast import (
    BUNDLED_RULES_PATH,
    FLOW_RULES_PATH,
    JavaScriptAnalyzer,
)
from tests.rules import code_map
from tests.rules.crafted_scan import analyzer_output, raw_finding, scan

# Any three bundled rules and any two trace rules: the record is the same for all.
ONE, TWO, THREE = sorted(i for i, rule in code_map.code_rules().items() if rule["file"] == "code")[:3]
TRACE, TRACE_2 = sorted(i for i, rule in code_map.code_rules().items() if rule["file"] == "flow")[:2]
CODE, FLOW = str(BUNDLED_RULES_PATH), str(FLOW_RULES_PATH)
NONE = {"timeouts": 0, "files": 0, "by_rule": {}, "examples": []}
NEITHER = {**NONE, "fixpoint": NONE}
# The stand-in answers the second try as it answered the first.
def _again(files):
    return {"second_try": {"files": files, "finished": 0}}


def _entry(path, rule_id, kind="Timeout"):
    """An error entry as Semgrep 1.182 writes it."""
    entry = {"code": 2, "level": "warn", "type": kind, "path": path, "message": f"{kind} at {path}"}
    return {**entry, "rule_id": rule_id} if rule_id else entry


def _fixpoint(path, rule_id):
    """A fixpoint timeout as Semgrep 1.182 lists it, with its timing data."""
    where = {"line": 1, "col": 1, "offset": 0}
    return {
        "error_type": "Fixpoint timeout",
        "severity": "warn",
        "message": f"Fixpoint timeout while performing taint analysis at {path}:1:0 [rules: 2, first: {rule_id}]",
        "location": {"path": path, "start": where, "end": where},
    }


def _semgrep(monkeypatch, timeouts, prefix="", fixpoint=None):
    """Stand in for Semgrep: both kinds of timeout are {rule file: {file name: [rule id]}}."""

    def run(command, **_):
        config = command[command.index("--config") + 1]
        targets = command[command.index("0") + 1:]

        def listed(entry, kind):
            named = [(path, rule) for path in targets for rule in kind.get(config, {}).get(Path(path).name, [])]
            return [entry(path, rule and prefix + rule) for path, rule in named]

        report = {
            "results": [],
            "errors": listed(_entry, timeouts),
            "paths": {"scanned": targets},
            "time": {"fixpoint_timeouts": listed(_fixpoint, fixpoint or {})},
        }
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


in_every_mode = pytest.mark.parametrize(
    "scanning",
    [{}, {"parallel_enabled": False}, {"parallel_enabled": False, "batch_enabled": False}],
    ids=["side by side", "one batch", "file by file"],
)


@pytest.mark.parametrize("prefix", ["", "src.extension_shield.config."])
@in_every_mode
def test_each_rule_that_ran_out_of_time_is_recorded_with_its_file(monkeypatch, tmp_path, scanning, prefix):
    ran_out = {"a.js": [THREE, ONE, TWO], "c.js": [TWO]}
    _semgrep(monkeypatch, {CODE: ran_out}, prefix)
    result = _analyze(tmp_path, ["a.js", "b.js", "c.js", "d.js", "e.js", "f.js"], scanning)

    assert result["rule_timeouts"]["code"] == {
        **NEITHER,
        "timeouts": 4,
        "files": 2,
        "by_rule": {ONE: 1, TWO: 2, THREE: 1},
        "examples": [{"file": "a.js", "rules": [ONE, TWO, THREE]}, {"file": "c.js", "rules": [TWO]}],
        **_again(2),
    }
    # Coverage says what it said before.
    coverage = result["coverage"]
    assert (coverage["state"], coverage["unanalyzed_examples"]) == ("partial", ["a.js", "c.js"])
    assert coverage["skipped_files"] == [
        {"file": name, "reason": "Semgrep did not finish this file (Timeout)"} for name in ("a.js", "c.js")
    ]


@pytest.mark.parametrize("prefix", ["", "src.extension_shield.config."])
@in_every_mode
def test_the_two_kinds_are_kept_apart(monkeypatch, tmp_path, scanning, prefix):
    files = ["a.js", "b.js", "c.js", "d.js", "e.js", "f.js"]
    out_of_time = {FLOW: {"a.js": [TRACE]}}
    _semgrep(monkeypatch, out_of_time, prefix)
    plain = _analyze(tmp_path, files, scanning)
    in_a_function = {"a.js": [TRACE], "c.js": [TRACE_2, TRACE, TRACE_2]}
    _semgrep(monkeypatch, out_of_time, prefix, {FLOW: in_a_function})
    result = _analyze(tmp_path, files, scanning)

    recorded = result.pop("rule_timeouts")
    assert recorded == {
        "code": NEITHER,
        "flow": {
            "timeouts": 1,
            "files": 1,
            "by_rule": {TRACE: 1},
            "examples": [{"file": "a.js", "rules": [TRACE]}],
            "fixpoint": {
                "timeouts": 3,
                "files": 2,
                "by_rule": {TRACE: 2, TRACE_2: 1},
                "examples": [
                    {"file": "a.js", "rules": [TRACE]},
                    {"file": "c.js", "rules": [TRACE, TRACE_2]},
                ],
            },
            **_again(1),
        },
    }
    # How far each script was read counts both kinds.
    late = {"file": "a.js", "read": "part", "why": ["rule_time"]}
    assert plain["flow_coverage"].pop("traced")["examples"] == [late]
    assert result["flow_coverage"].pop("traced")["examples"] == [
        {**late, "why": ["function_time", "rule_time"]},
        {"file": "c.js", "read": "part", "why": ["function_time"]},
    ]
    # Everything else in the result says what it said before.
    assert plain.pop("rule_timeouts")["flow"] == {**recorded["flow"], "fixpoint": NONE}
    assert result == plain


def test_the_two_runs_are_kept_apart(monkeypatch, tmp_path):
    _semgrep(monkeypatch, {CODE: {"a.js": [TWO]}, FLOW: {"b.js": [TRACE]}})
    result = _analyze(tmp_path, ["a.js", "b.js"])

    recorded = result["rule_timeouts"]
    assert recorded["code"]["examples"] == [{"file": "a.js", "rules": [TWO]}]
    assert recorded["flow"]["examples"] == [{"file": "b.js", "rules": [TRACE]}]
    # A trace rule that ran out of time leaves the main coverage alone, and is
    # not named in the coverage of its own run.
    assert result["coverage"]["unanalyzed_examples"] == ["a.js"]
    assert result["flow_coverage"] == {
        "ran": True, "files": 2, "incomplete": ["b.js"], "too_large": [], "error": None,
        "traced": {
            "full": 1, "part": 1, "none": 0, "why": {"rule_time": 1},
            "examples": [{"file": "b.js", "read": "part", "why": ["rule_time"]}],
        },
        # No script holds what the rule for the value of a password field needs.
        "password_run": {
            "failed": False, "files": 2, "given": 0, "left_out": 2, "incomplete_files": 0, "incomplete": [],
        },
    }


def test_a_scan_that_finished_records_zero(monkeypatch, tmp_path):
    _semgrep(monkeypatch, {})
    assert _analyze(tmp_path, ["a.js"])["rule_timeouts"] == {"code": NEITHER, "flow": NEITHER}


def test_a_trace_that_did_not_run_has_no_record(monkeypatch, tmp_path):
    _semgrep(monkeypatch, {})
    result = _analyze(tmp_path, ["a.js"], {"flow_rules_enabled": False})
    assert result["rule_timeouts"] == {"code": NEITHER, "flow": None}


def test_a_file_that_semgrep_got_under_another_name_is_recorded_under_its_own(monkeypatch, tmp_path):
    _semgrep(monkeypatch, {CODE: {"m0.js": [ONE]}}, fixpoint={FLOW: {"m0.js": [TRACE]}})
    recorded = _analyze(tmp_path, ["tool.min.js"])["rule_timeouts"]
    assert recorded["code"]["examples"] == [{"file": "tool.min.js", "rules": [ONE]}]
    assert recorded["flow"]["fixpoint"]["examples"] == [{"file": "tool.min.js", "rules": [TRACE]}]


def test_every_timeout_is_counted_and_a_few_files_are_named(monkeypatch, tmp_path):
    files = [f"s{number:02}.js" for number in range(MAX_EXAMPLES + 5)]
    _semgrep(
        monkeypatch,
        {CODE: {name: [ONE, TWO] for name in files}},
        fixpoint={FLOW: {name: [TRACE, TRACE_2] for name in files}},
    )
    recorded = _analyze(tmp_path, files)["rule_timeouts"]

    for part, rules in (
        (recorded["code"], (ONE, TWO)),
        (recorded["flow"]["fixpoint"], (TRACE, TRACE_2)),
    ):
        assert (part["timeouts"], part["files"]) == (2 * len(files), len(files))
        assert part["by_rule"] == Counter({rule: len(files) for rule in rules})
        assert [item["file"] for item in part["examples"]] == files[:MAX_EXAMPLES]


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
    assert evidence["timeouts"] == [
        (TIMEOUT, "/pkg/d.js", TWO), (TIMEOUT, "/pkg/d.js", "no.rule.of.ours"),
    ]


def _decoded(timing, *files):
    report = {"results": [], "errors": [], "paths": {"scanned": list(files)}, "time": timing}
    answer = subprocess.CompletedProcess([], 0, stdout=json.dumps(report))
    return JavaScriptAnalyzer._decode_semgrep_result(answer, list(files), None, frozenset({TRACE, TRACE_2}))


@pytest.mark.parametrize("timing", [
    None, [], "text", {}, {"fixpoint_timeouts": None}, {"fixpoint_timeouts": "text"},
    {"fixpoint_timeouts": [
        None, "text", {}, {"location": None}, {"location": {"path": 7}},
        {"location": {"path": "/pkg/a.js"}},
        {"location": {"path": "/pkg/a.js"}, "message": "Fixpoint timeout"},
        _fixpoint("/pkg/a.js", ""),
        _fixpoint("/elsewhere/a.js", TRACE),
    ]},
])
def test_an_entry_of_another_shape_is_not_recorded_and_stops_nothing(timing):
    evidence = _decoded(timing, "/pkg/a.js")
    assert (evidence["timeouts"], evidence["incomplete"], evidence["scan_error"]) == ([], {}, None)


def test_the_rule_is_read_from_the_end_of_the_message():
    path = "/pkg/a[rules: 1, first: b].js"
    timing = {"fixpoint_timeouts": [_fixpoint(path, f"config.{TRACE}"), _fixpoint(path, "no.rule.of.ours")]}
    assert _decoded(timing, path)["timeouts"] == [
        (FIXPOINT, path, TRACE), (FIXPOINT, path, "no.rule.of.ours"),
    ]


ONE_TIMEOUT = {"timeouts": 1, "files": 1, "by_rule": {TWO: 1}, "examples": [{"file": "a.js", "rules": [TWO]}]}
RECORD = {"code": {**ONE_TIMEOUT, "fixpoint": NONE}, "flow": NEITHER}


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
