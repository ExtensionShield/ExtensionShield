"""The scan records how far the data-flow rules read each script, and why no further.

Every script of the package counts once. The record is kept with the scan, no page shows
it, and nothing that decides reads it.
"""

import json
import subprocess
from pathlib import Path

import pytest

from extension_shield.api.retired_score_fields import strip_report
from extension_shield.core.analyzers import sast
from extension_shield.core.analyzers.rule_timeouts import FIXPOINT, TIMEOUT
from extension_shield.core.analyzers.sast import FLOW_RULES_PATH, JavaScriptAnalyzer
from extension_shield.core.analyzers.trace_record import MAX_EXAMPLES, of_run, record
from tests.core.test_file_names import CODE_RULE, FLOW_RULE
from tests.core.test_second_try import FLOW, RULES, Semgrep, _analyze, _out_of_time
from tests.core.test_semgrep_arguments import RUNS
from tests.rules import code_map, crafted_scan

RULE_IDS = RULES[FLOW]
ALL_OUT = [(TIMEOUT, "a.js", rule) for rule in RULE_IDS]


def _of_one(timeouts=(), unfinished=(), failed=False, again=None, found=("a.js",)):
    second_tries = {"a.js": again} if again else {}
    return of_run(["a.js"], dict.fromkeys(found, []), timeouts, unfinished, failed, second_tries, RULE_IDS)["a.js"]


def test_the_stand_in_has_every_data_flow_rule():
    assert set(RULE_IDS) == sast.rule_ids(str(FLOW_RULES_PATH))


@pytest.mark.parametrize(
    "run, read",
    [
        ({}, ("full", [])),
        ({"timeouts": ALL_OUT[:1], "unfinished": ["a.js"]}, ("part", ["rule_time"])),
        ({"timeouts": ALL_OUT, "unfinished": ["a.js"]}, ("none", ["rule_time"])),
        ({"timeouts": [(FIXPOINT, "a.js", RULE_IDS[0])]}, ("part", ["function_time"])),
        ({"timeouts": [(FIXPOINT, "a.js", rule) for rule in RULE_IDS]}, ("part", ["function_time"])),
        ({"unfinished": ["a.js"]}, ("part", ["unfinished"])),
        ({"timeouts": ALL_OUT, "unfinished": ["b.js"], "failed": True}, ("part", ["failed", "rule_time"])),
        ({"failed": True}, ("part", ["failed"])),
        ({"failed": True, "found": ()}, ("none", ["failed"])),
    ],
)
def test_how_far_one_script_was_read(run, read):
    assert _of_one(**run) == read


@pytest.mark.parametrize(
    "again, read",
    [
        ({"incomplete": {}, "timeouts": []}, ("full", [])),
        ({"incomplete": {}, "timeouts": [(FIXPOINT, "/x/a.js", RULE_IDS[0])]}, ("part", ["function_time"])),
        ({"incomplete": {"/x/a.js": "Timeout"}, "timeouts": ALL_OUT[:1]}, ("part", ["rule_time"])),
        ({"incomplete": {"/x/a.js": "Timeout"}, "timeouts": ALL_OUT}, ("none", ["rule_time"])),
        ({"incomplete": {"/x/a.js": "Out of memory"}, "timeouts": []}, ("none", ["rule_time"])),
        (None, ("none", ["rule_time"])),
    ],
    ids=["to its end", "one function left", "not to its end", "all rules late again", "out of memory", "no second try"],
)
def test_a_second_try_counts_when_it_read_the_script_to_its_end(again, read):
    assert _of_one(ALL_OUT, ["a.js"], again=again) == read


@pytest.mark.parametrize("runs", RUNS)
def test_every_script_of_the_package_counts_once(monkeypatch, tmp_path, runs):
    # The rules that run out of time on a script, in its first try and in its second.
    late = {"late.js": ([0], []), "never.js": ([0, 1, 2], [0, 1, 2]), "slow.js": ([0, 1, 2], [1])}

    def second_try(command):
        path = command[-1]
        errors = [_out_of_time(RULE_IDS[number], path) for number in late[Path(path).name][1]]
        report = {"results": [], "errors": errors, "paths": {"scanned": [path]}}
        return subprocess.CompletedProcess(command, 0, json.dumps(report), "")

    Semgrep(monkeypatch, FLOW, {name: ([], first) for name, (first, _) in late.items()}, second_try)
    monkeypatch.setattr(JavaScriptAnalyzer, "_too_large", lambda _, path: (path.endswith("huge.js"), "too large"))
    files = {**dict.fromkeys([*late, "read.js"], "1;"), "wide.js": "1;" * 1024, "huge.js": "1;"}
    result, _ = _analyze(tmp_path, files, runs, flow_max_file_size_kb=1)

    assert result["flow_coverage"]["traced"] == {
        "full": 2, "part": 1, "none": 3, "why": {"rule_time": 2, "too_large": 2},
        "examples": [
            {"file": "huge.js", "read": "none", "why": ["too_large"]},
            {"file": "never.js", "read": "none", "why": ["rule_time"]},
            {"file": "slow.js", "read": "part", "why": ["rule_time"]},
            {"file": "wide.js", "read": "none", "why": ["too_large"]},
        ],
    }
    # A script that only its second try read to the end is still in the list of unfinished ones.
    assert result["flow_coverage"]["incomplete"] == sorted(late)


@pytest.mark.parametrize("runs", RUNS)
def test_scripts_that_no_run_read(monkeypatch, tmp_path, runs):
    Semgrep(monkeypatch, FLOW, {})
    files = dict.fromkeys(["a.js", "b.js", "c.js"], "1;" * 1024)

    def why(**scanning):
        result, _ = _analyze(tmp_path, files, runs, **scanning)
        traced = result["flow_coverage"]["traced"]
        assert (traced["full"], traced["part"], traced["none"]) == (0, 0, 3)
        assert result["flow_coverage"]["ran"] is False
        return traced["why"]

    assert why(flow_max_file_size_kb=1) == {"too_large": 3}
    assert why(flow_rules_enabled=False) == {"not_run": 3}
    monkeypatch.setattr(sast, "FLOW_RULES_PATH", tmp_path / "missing.yaml")
    assert why() == {"not_run": 3}


def test_a_batch_that_is_lost_leaves_its_scripts_unread(monkeypatch, tmp_path):
    Semgrep(monkeypatch, FLOW, {})
    answered = JavaScriptAnalyzer._run_semgrep_batch_scan

    def scan(paths, extension_dir, config, *args, **kwargs):
        if config == FLOW and any(path.endswith("a.js") for path in paths):
            raise OSError("lost")
        return answered(paths, extension_dir, config, *args, **kwargs)

    monkeypatch.setattr(JavaScriptAnalyzer, "_run_semgrep_batch_scan", staticmethod(scan))
    files = dict.fromkeys(["a.js", "b.js", "c.js"], "1;")
    result, _ = _analyze(tmp_path, files, "batches side by side")

    traced = result["flow_coverage"]["traced"]
    assert result["flow_coverage"]["error"] and traced["why"] == {"failed": 3}
    # Which of the other batches came to its end is not known, so none counts as full.
    assert [entry["read"] for entry in traced["examples"]] == ["none", "part", "part"]


def test_every_script_is_counted_and_a_few_are_named():
    names = [f"s{number:04}.js" for number in range(MAX_EXAMPLES + 5)]
    traced = record({"a.js": ("full", []), **dict.fromkeys(names, ("none", ["too_large"]))})
    assert (traced["full"], traced["none"], traced["why"]) == (1, len(names), {"too_large": len(names)})
    assert [entry["file"] for entry in traced["examples"]] == names[:MAX_EXAMPLES]


# What a gate could take for a finding, a reason or a rule: the record may not reach it.
WORST = {
    "full": 0, "part": 1, "none": 1, "why": {"failed": 1, "too_large": 1},
    "examples": [
        {"file": "background.js", "read": "none", "why": ["too_large"]},
        {"file": "content.js", "read": "part", "why": ["failed"]},
    ],
}
FOUND = {
    "nothing": ([], []),
    "a traced flow": ([], [FLOW_RULE]),
    "a rule that blocks": ([CODE_RULE], []),
}


@pytest.mark.parametrize("found", FOUND)
def test_the_record_moves_nothing(found):
    findings, flows = ([crafted_scan.raw_finding(rule) for rule in rules] for rules in FOUND[found])
    without = crafted_scan.analyzer_output(findings, flows, files=2)
    outcomes = [crafted_scan.scan(javascript=without)]
    for traced in (record({}), WORST):
        coverage = {**without["flow_coverage"], "traced": traced}
        outcomes.append(crafted_scan.scan(javascript={**without, "flow_coverage": coverage}))

    for part in ("verdict", "row", "areas", "signals", "matched", "conditions", "deciding"):
        assert all(getattr(outcome, part) == getattr(outcomes[0], part) for outcome in outcomes), part


def test_the_record_is_named_only_where_it_is_made_and_where_it_is_left_out():
    named = {
        path.relative_to(code_map.SRC).as_posix()
        for path in code_map.SRC.rglob("*.py")
        if '"traced"' in path.read_text(encoding="utf-8")
    }
    assert named == {"core/analyzers/sast.py", "api/retired_score_fields.py"}


def test_a_served_report_is_the_same_with_and_without_the_record():
    def report(**record_too):
        javascript = crafted_scan.analyzer_output(files=2)
        javascript["flow_coverage"].update(record_too)
        bundle = crafted_scan.scan(javascript=javascript).bundle
        return {"sast_results": javascript, "governance_bundle": bundle, "summary": {"governance_bundle": bundle}}

    plain, saved = report(), report(traced=WORST)
    for part in (saved["sast_results"], saved["governance_bundle"]["signal_pack"]["sast"]):
        assert part["flow_coverage"]["traced"] == WORST
    for part in ("sast_results", "governance_bundle", "summary"):
        served = json.dumps(strip_report(saved)[part])
        assert '"traced"' not in served and '"flow_coverage"' in served
    assert strip_report(saved)["sast_results"] == strip_report(plain)["sast_results"]
