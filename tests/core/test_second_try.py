"""A file that a rule ran out of time on is read a second time.

The second try reads the file on its own, with more time for each rule. What it finds
is added, and the file still counts as not finished. All second tries of a scan share
one time limit.
"""

import json
import subprocess
from pathlib import Path
from types import SimpleNamespace

import pytest

from extension_shield.core.analyzers import sast
from extension_shield.core.analyzers.sast import (
    BUNDLED_RULES_PATH,
    FLOW_RULES_PATH,
    SECOND_TRY_ARGS,
    SECOND_TRY_MEMORY_MB,
    SECOND_TRY_SECONDS,
    SEMGREP_TARGET_ARGS,
    THIRD_PARTY_RULE,
    JavaScriptAnalyzer,
)
from tests.core.test_semgrep_arguments import (
    KEYS_KEPT,
    KEYS_SENT,
    PASSWORD_KEPT,
    PASSWORD_SENT,
    RUNS,
    requires_semgrep,
)
from tests.rules import code_map, crafted_scan

# Any three rules of each rule file: the second try is the same for all.
RULES = {
    str(path): sorted(i for i, rule in code_map.code_rules().items() if rule["file"] == name)[:3]
    for path, name in ((BUNDLED_RULES_PATH, "code"), (FLOW_RULES_PATH, "flow"))
}
CODE, FLOW = RULES
either_run = pytest.mark.parametrize("config", RULES, ids=["code run", "trace run"])


def _at(rule, path, number):
    where = {"line": number, "col": 1, "offset": number}
    return {"check_id": rule, "path": path, "start": where, "end": where, "extra": {"severity": "ERROR"}}


def _out_of_time(rule, path, kind="Timeout"):
    return {"level": "warn", "type": kind, "path": path, "rule_id": rule, "message": ""}


class Semgrep:
    """Stands in for Semgrep. A try is {file name: (numbers of the rules that match,
    numbers of the rules that run out of time)}; a file it does not name has neither.
    ``config`` is the run that this is about, None for both."""

    def __init__(self, monkeypatch, config, first, second=None, kind="Timeout"):
        self.config, self.first, self.second, self.kind = config, first, second or {}, kind
        self.second_tries = []
        monkeypatch.setattr(JavaScriptAnalyzer, "_is_semgrep_installed", staticmethod(lambda: True))
        monkeypatch.setattr(JavaScriptAnalyzer, "_resolve_semgrep_executable", staticmethod(lambda: "semgrep"))
        monkeypatch.setattr(sast.subprocess, "run", self.run)

    def run(self, command, timeout, **_):
        config, targets = command[2], [part for part in command if part.endswith(".js")]
        again = command[6 + len(SEMGREP_TARGET_ARGS):-len(targets) - 2] == list(SECOND_TRY_ARGS)
        says = (self.second if again else self.first) if self.config in (config, None) else {}
        if again:
            self.second_tries.append((command, timeout))
            if callable(self.second):
                return self.second(command)
        results, errors = [], []
        for path in targets:
            match, out = says.get(Path(path).name, ((), ()))
            results += [_at(RULES[config][n], path, n) for n in match]
            errors += [_out_of_time(RULES[config][n], path, self.kind) for n in out]
        report = {"results": results, "errors": errors, "paths": {"scanned": targets}}
        return subprocess.CompletedProcess(command, 1 if results else 0, json.dumps(report), "")


def _analyze(root, files, runs="one batch", **scanning):
    root.mkdir(exist_ok=True)
    for name, text in files.items():
        (root / name).write_text(text)
    manifest = {
        "manifest_version": 3, "name": "Tool", "version": "1.0",
        "content_scripts": [{"matches": ["https://site.example/*"], "js": list(files)}],
    }
    analyzer = JavaScriptAnalyzer()
    analyzer.sast_config = {"scanning": {**RUNS[runs], **scanning}}
    result = analyzer.analyze(str(root), manifest=manifest)
    return result, crafted_scan.scan(manifest, javascript=result).verdict


def _seen(result, config):
    """Of one run: the numbers of the rules that match in slow.js, the files it did not
    finish, and what it recorded about time."""
    code = config == CODE
    found = (result["sast_findings"] if code else result["flow_findings"]).get("slow.js", [])
    coverage = result["coverage"]["unanalyzed_examples"] if code else result["flow_coverage"]["incomplete"]
    record = result["rule_timeouts"]["code" if code else "flow"]
    return [RULES[config].index(f["check_id"]) for f in found], coverage, (record["by_rule"], record.get("second_try"))


@either_run
@pytest.mark.parametrize("finished", [True, False], ids=["read to the end", "not finished again"])
@pytest.mark.parametrize("runs", RUNS)
def test_a_second_try_adds_what_it_finds(monkeypatch, tmp_path, config, runs, finished):
    Semgrep(monkeypatch, config, {"slow.js": ([0], [1, 2])}, {"slow.js": ([0, 1], [] if finished else [2])})
    files = {"a.js": "1;", "slow.js": "2;", "z.js": "3;"}
    without, _ = _analyze(tmp_path, files, runs, second_try_seconds=0)
    result, _ = _analyze(tmp_path, files, runs)

    left = {RULES[config][1]: 1, RULES[config][2]: 1}
    assert _seen(without, config) == ([0], ["slow.js"], (left, None))
    assert _seen(result, config) == ([0, 1], ["slow.js"], (left, {"files": 1, "finished": int(finished)}))
    # The record of how far it was read takes a second try that ended (test_trace_record.py).
    traced = [run["flow_coverage"].pop("traced")["full"] for run in (without, result)]
    assert traced == ([3, 3] if config == CODE else [2, 2 + finished])
    # The file counts as before.
    for part in ("coverage", "flow_coverage"):
        assert result[part] == without[part]


@pytest.mark.parametrize(
    "call",
    ["fetch('https://other.example/a');", "x.open('GET', 'https://other.example/a');"],
    ids=["fetch", "request object"],
)
@pytest.mark.parametrize("runs", RUNS)
def test_a_second_try_leaves_what_the_text_checks_find(monkeypatch, tmp_path, runs, call):
    def answer(command):
        report = {"results": [_at(THIRD_PARTY_RULE, command[-1], 1)], "errors": [], "paths": {"scanned": [command[-1]]}}
        return subprocess.CompletedProcess(command, 1, json.dumps(report), "")

    files = {"a.js": f"const x = new XMLHttpRequest();\n{call}\n", "slow.js": "2;"}
    Semgrep(monkeypatch, CODE, {"slow.js": ([], [1])}, answer)
    without, _ = _analyze(tmp_path, files, runs, second_try_seconds=0)
    result, _ = _analyze(tmp_path, files, runs)

    found = without["sast_findings"]
    assert (len(found["a.js"]), found["slow.js"]) == (1, [])
    assert result["sast_findings"]["a.js"] == found["a.js"]
    assert [f["check_id"] for f in result["sast_findings"]["slow.js"]] == [THIRD_PARTY_RULE]


def _in_order(found):
    return {rel: sorted(map(json.dumps, findings)) for rel, findings in found.items()}


def _raises(error):
    def answer(_command):
        raise error
    return answer


FAILURES = {
    "stopped": _raises(subprocess.TimeoutExpired("semgrep", 1)),
    "not started": _raises(OSError("no")),
    "killed": lambda command: subprocess.CompletedProcess(command, -9, "", ""),
    "no answer": lambda command: subprocess.CompletedProcess(command, 0, "text", ""),
    "failed": lambda command: subprocess.CompletedProcess(
        command, 2, json.dumps({"results": [], "errors": [], "paths": {"scanned": [command[-1]]}}), ""
    ),
    "another file": lambda command: subprocess.CompletedProcess(
        command, 0, json.dumps({"results": [], "errors": [], "paths": {"scanned": ["/other.js"]}}), ""
    ),
    "out of memory": lambda command: subprocess.CompletedProcess(
        command,
        0,
        json.dumps({
            "results": [],
            "errors": [{"level": "warn", "type": "Out of memory", "path": command[-1], "message": ""}],
            "paths": {"scanned": [command[-1]]},
        }),
        "",
    ),
}


@either_run
@pytest.mark.parametrize("failure", FAILURES)
def test_a_second_try_that_fails_changes_nothing(monkeypatch, tmp_path, config, failure):
    first, files = {"slow.js": ([0], [1, 2])}, {"a.js": "1;", "slow.js": "2;"}
    Semgrep(monkeypatch, config, first)
    without, verdict = _analyze(tmp_path, files, second_try_seconds=0)
    Semgrep(monkeypatch, config, first, FAILURES[failure])
    result, same = _analyze(tmp_path, files)

    record = result["rule_timeouts"]["code" if config == CODE else "flow"]
    assert record.pop("second_try") == {"files": 1, "finished": 0}
    assert (result, same) == (without, verdict)


@either_run
def test_a_second_try_reads_one_file_and_the_smallest_first(monkeypatch, tmp_path, config):
    monkeypatch.setattr(sast, "SECOND_TRIES_AT_ONCE", 1)
    slow = ([], [0, 1, 2])
    # Semgrep gets the fourth file under another name.
    semgrep = Semgrep(monkeypatch, config, {"big.js": slow, "small.js": slow, "m3.js": slow})
    files = {"big.js": "1;" * 30, "read.js": "1;", "small.js": "1;" * 10, "tool.min.js": "1;" * 20}
    _analyze(tmp_path, files)

    commands = [command for command, _ in semgrep.second_tries]
    assert [Path(command[-1]).name for command in commands] == ["small.js", "m0.js", "big.js"]
    limits = ["--timeout", "30", "--timeout-threshold", "0", "--max-memory", "3000"]
    start = ["semgrep", "--config", config, "--json", "--jobs", "1", *SEMGREP_TARGET_ARGS, *limits]
    assert [command[:-1] for command in commands] == [start] * 3


@pytest.mark.parametrize(
    "seconds, tries, counts",
    [
        (60, [(CODE, "a.js", 60), (CODE, "b.js", 35), (CODE, "c.js", 10)], ({"files": 3, "finished": 3}, None)),
        (
            130,
            [(CODE, "a.js", 130), (CODE, "b.js", 105), (CODE, "c.js", 80), (CODE, "d.js", 55), (FLOW, "a.js", 30), (FLOW, "b.js", 5)],
            ({"files": 4, "finished": 4}, {"files": 2, "finished": 2}),
        ),
    ],
)
def test_all_second_tries_share_one_time_limit(monkeypatch, tmp_path, seconds, tries, counts):
    clock = [0.0]

    def answer(command):
        clock[0] += 25
        report = {"results": [], "errors": [], "paths": {"scanned": [command[-1]]}}
        return subprocess.CompletedProcess(command, 0, json.dumps(report), "")

    files = {f"{name}.js": "1;" for name in "abcd"}
    semgrep = Semgrep(monkeypatch, None, dict.fromkeys(files, ([], [0])), answer)
    monkeypatch.setattr(sast, "SECOND_TRIES_AT_ONCE", 1)
    monkeypatch.setattr(sast, "time", SimpleNamespace(monotonic=lambda: clock[0]))
    result, _ = _analyze(tmp_path, files, second_try_seconds=seconds)

    # Each one may run for what is left of the time, and the trace comes last.
    assert [(command[2], Path(command[-1]).name, left) for command, left in semgrep.second_tries] == tries
    assert tuple(result["rule_timeouts"][run].get("second_try") for run in ("code", "flow")) == counts


def test_only_a_file_that_ran_out_of_time_has_a_second_try(monkeypatch, tmp_path):
    semgrep = Semgrep(monkeypatch, CODE, {"slow.js": ([0], [1])}, kind="PartialParsing")
    result, _ = _analyze(tmp_path, {"slow.js": "1;"})
    assert semgrep.second_tries == []
    assert _seen(result, CODE) == ([0], ["slow.js"], ({}, None))


@pytest.mark.parametrize("setting", [0, 0.0, -1])
def test_the_settings_can_turn_it_off(monkeypatch, tmp_path, setting):
    semgrep = Semgrep(monkeypatch, CODE, {"slow.js": ([0], [1, 2])}, {"slow.js": ([0, 1], [])})
    result, _ = _analyze(tmp_path, {"slow.js": "1;"}, second_try_seconds=setting)
    assert semgrep.second_tries == []
    assert _seen(result, CODE)[:2] == ([0], ["slow.js"])


@pytest.mark.parametrize("setting", [None, "30", "", True, [30]], ids=repr)
def test_a_setting_that_is_no_number_gives_the_default(monkeypatch, tmp_path, setting):
    semgrep = Semgrep(monkeypatch, CODE, {"slow.js": ([0], [1, 2])}, {"slow.js": ([0, 1], [])})
    result, _ = _analyze(tmp_path, {"slow.js": "1;"}, second_try_seconds=setting)
    assert _seen(result, CODE)[:2] == ([0, 1], ["slow.js"])
    assert 0 < semgrep.second_tries[0][1] <= SECOND_TRY_SECONDS
    assert JavaScriptAnalyzer().sast_config["scanning"]["second_try_seconds"] == SECOND_TRY_SECONDS > 0


@pytest.mark.parametrize(
    "setting, limit",
    [({"second_try_memory_mb": 1500}, 1500)]
    + [({"second_try_memory_mb": said}, SECOND_TRY_MEMORY_MB) for said in (0, -1, None, "2000", 2000.5, True, [2000])]
    + [({}, SECOND_TRY_MEMORY_MB)],
    ids=repr,
)
def test_the_settings_can_set_the_memory_limit(monkeypatch, tmp_path, setting, limit):
    semgrep = Semgrep(monkeypatch, None, {"slow.js": ([], [0])})
    _analyze(tmp_path, {"slow.js": "1;"}, **setting)
    assert [command[-3:-1] for command, _ in semgrep.second_tries] == [["--max-memory", str(limit)]] * 2
    assert JavaScriptAnalyzer().sast_config["scanning"]["second_try_memory_mb"] == SECOND_TRY_MEMORY_MB > 0


@requires_semgrep
@pytest.mark.parametrize(
    "code, verdict",
    [(KEYS_SENT, "BLOCK"), (KEYS_KEPT, "NEEDS_REVIEW"), (PASSWORD_SENT, "NEEDS_REVIEW"), (PASSWORD_KEPT, "NEEDS_REVIEW")],
    ids=["code run, sent", "code run, kept", "trace run, sent", "trace run, kept"],
)
def test_the_second_try_finds_what_a_first_try_that_finished_finds(monkeypatch, tmp_path, code, verdict):
    finished, _ = _analyze(tmp_path, {"a.js": code})
    real = subprocess.run

    def run(command, **kwargs):
        """The first try runs out of time with nothing found; the second is the real one."""
        # A call with another rule file, as the one for the value of a password field, is real too.
        if "--json" not in command or "--timeout" in command or command[2] not in RULES:
            return real(command, **kwargs)
        path = command[-1]
        errors = [_out_of_time(RULES[command[2]][0], path)]
        report = {"results": [], "errors": errors, "paths": {"scanned": [path]}}
        return subprocess.CompletedProcess(command, 0, json.dumps(report), "")

    monkeypatch.setattr(sast.subprocess, "run", run)
    unfinished, review = _analyze(tmp_path, {"a.js": code}, second_try_seconds=0)
    assert (unfinished["coverage"]["state"], review) == ("not_analyzed", "NEEDS_REVIEW")

    result, reached = _analyze(tmp_path, {"a.js": code})
    assert (result["coverage"], reached) == (unfinished["coverage"], verdict)
    for run_name in ("code", "flow"):
        assert result["rule_timeouts"][run_name]["second_try"] == {"files": 1, "finished": 1}
    for run_name in ("sast_findings", "flow_findings"):
        assert _in_order(result[run_name]) == _in_order(finished[run_name])
