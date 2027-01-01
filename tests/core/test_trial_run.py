"""Data-flow rules on trial get a Semgrep run of their own, and what they match is only noted.

The run is off unless the settings turn it on. It starts after every run that counts and
gets no second try. Its notes are kept with the scan, no served report holds them, and
nothing that decides reads them.
"""

import json
import subprocess
from pathlib import Path

import pytest

from extension_shield.api.retired_score_fields import strip_batch, strip_enforcement, strip_report, strip_rows
from extension_shield.core.analyzers import outside_calls, password_run, sast, trial_run
from extension_shield.core.analyzers.sast import (
    BUNDLED_RULES_PATH,
    FLOW_RULES_PATH,
    SECOND_TRY_ARGS,
    JavaScriptAnalyzer,
)
from extension_shield.core.package_notes import MAX_EXAMPLES, REDIRECT_TO_ADDRESS
from extension_shield.governance.signal_extractor import NAMED_SIGNAL_RULES
from extension_shield.scoring import gates
from tests.core.test_second_try import RULES, _at, _out_of_time
from tests.core.test_semgrep_arguments import RUNS
from tests.rules import code_map, crafted_scan

CODE, FLOW = str(BUNDLED_RULES_PATH), str(FLOW_RULES_PATH)
ON_TRIAL = ["trial.first.sent_out", "trial.second.sent_out"]
# Rules that a rule file on trial must not hold, one of them a rule that counts: their
# matches are not noted.
MISPLACED = [RULES[str(FLOW_RULES_PATH)][0], "other.rule"]
SOURCE = "const secret = document.cookie;"
MANIFEST = {
    "manifest_version": 3, "name": "Tool", "version": "1.0",
    "content_scripts": [{"matches": ["https://site.example/*"], "js": ["content.js", "slow.js"]}],
    "background": {"service_worker": "background.js"},
}
FILES = {"content.js": SOURCE, "slow.js": "2;", "background.js": "3;"}


@pytest.fixture(autouse=True)
def rule_file(monkeypatch, tmp_path):
    """A rule file on trial, in place of the bundled one."""
    path = tmp_path / "rules-on-trial.yaml"
    rules = [{"id": rule_id, "message": "m", "severity": "WARNING", "languages": ["js"], "pattern": "f()"}
             for rule_id in ON_TRIAL + MISPLACED]
    path.write_text(json.dumps({"rules": rules}), encoding="utf-8")
    monkeypatch.setattr(trial_run, "RULES_PATH", path)
    # The call of the rule for the value of a password field has tests of its own
    # (test_password_run.py). Here it gets no script.
    monkeypatch.setattr(password_run, "given", lambda config, files: [])
    return str(path)


class Semgrep:
    """Stands in for Semgrep and keeps every command. ``trial`` says how the run of the rules
    on trial ends: "matches", "nothing", "late", "fails" or "breaks"."""

    def __init__(self, monkeypatch, rule_file, trial="matches"):
        self.rule_file, self.trial, self.commands = rule_file, trial, []
        monkeypatch.setattr(JavaScriptAnalyzer, "_is_semgrep_installed", staticmethod(lambda: True))
        monkeypatch.setattr(JavaScriptAnalyzer, "_resolve_semgrep_executable", staticmethod(lambda: "semgrep"))
        monkeypatch.setattr(sast.subprocess, "run", self.run)

    def run(self, command, **_):
        self.commands.append(command)
        config, targets = command[2], [part for part in command if part.endswith(".js")]
        results, errors = [], []
        for path in targets:
            name = Path(path).name
            if config == self.rule_file:
                if self.trial == "breaks":
                    raise OSError(SOURCE)
                if self.trial == "fails":
                    return subprocess.CompletedProcess(command, 2, SOURCE, SOURCE)
                if self.trial == "matches" and name != "slow.js":
                    results += [_at(rule, path, n + 1) for n, rule in enumerate(ON_TRIAL + MISPLACED)]
                if self.trial == "late" or name == "slow.js":
                    errors += [_out_of_time(rule, path) for rule in ON_TRIAL]
            elif name == "content.js":
                # One match of a rule that counts, in the code run and in the trace run.
                results.append(_at(RULES[config][0], path, 1))
            elif name == "slow.js" and SECOND_TRY_ARGS[0] not in command:
                errors.append(_out_of_time(RULES[config][0], path))
        report = {"results": results, "errors": errors, "paths": {"scanned": targets}}
        return subprocess.CompletedProcess(command, 1 if results else 0, json.dumps(report), "")

    def configs(self):
        return [command[2] for command in self.commands]


def _analyze(root, runs="one batch", files=None, **scanning):
    root.mkdir(exist_ok=True)
    for name, text in (files or FILES).items():
        (root / name).write_text(text, encoding="utf-8")
    analyzer = JavaScriptAnalyzer()
    analyzer.sast_config = {"scanning": {**RUNS[runs], **scanning}}
    return analyzer.analyze(str(root), manifest=MANIFEST)


def _on(root, runs="one batch", **scanning):
    return _analyze(root, runs, trial_flow_rules_enabled=True, **scanning)


def _without_the_record(result):
    result = json.loads(json.dumps(result, default=str))
    record = result["flow_coverage"].pop(trial_run.KEY, None)
    return result, record


# --- the switch ---------------------------------------------------------------------


@pytest.mark.parametrize(
    "settings",
    [
        {}, {"scanning": {}}, {"scanning": None}, {"scanning": "true"}, [], None,
        *({"scanning": {"trial_flow_rules_enabled": value}} for value in (False, None, "true", "True", 1, 1.0, [True])),
    ],
    ids=str,
)
def test_anything_but_true_leaves_the_run_off(settings):
    assert trial_run.enabled(settings) is False


def test_true_turns_the_run_on():
    assert trial_run.enabled({"scanning": {"trial_flow_rules_enabled": True}}) is True


def test_the_bundled_settings_leave_the_run_off():
    assert JavaScriptAnalyzer().sast_config["scanning"]["trial_flow_rules_enabled"] is False


@pytest.mark.parametrize("written", [None, "{ not json", "[]", '{"scanning": {"trial_flow_rules_enabled": "true"}}'])
def test_a_settings_file_that_is_missing_or_broken_leaves_the_run_off(monkeypatch, tmp_path, written):
    path = tmp_path / "settings.json"
    if written is not None:
        path.write_text(written, encoding="utf-8")
    monkeypatch.setattr(sast, "SETTINGS_PATH", path)
    assert trial_run.enabled(JavaScriptAnalyzer().sast_config) is False


@pytest.mark.parametrize("name", ["TRIAL_FLOW_RULES_ENABLED", "trial_flow_rules_enabled", "SAST_TRIAL_FLOW_RULES_ENABLED"])
def test_no_environment_variable_turns_the_run_on(monkeypatch, tmp_path, rule_file, name):
    monkeypatch.setenv(name, "true")
    semgrep = Semgrep(monkeypatch, rule_file)
    assert trial_run.KEY not in _analyze(tmp_path)["flow_coverage"]
    assert rule_file not in semgrep.configs()
    assert trial_run.enabled(JavaScriptAnalyzer().sast_config) is False


@pytest.mark.parametrize("runs", RUNS)
def test_a_scan_with_the_run_off_never_starts_it(monkeypatch, tmp_path, rule_file, runs):
    semgrep = Semgrep(monkeypatch, rule_file)
    result = _analyze(tmp_path, runs)
    assert trial_run.KEY not in result["flow_coverage"] and rule_file not in semgrep.configs()
    assert rule_file not in json.dumps(semgrep.commands)


def test_without_a_rule_file_there_is_no_run(monkeypatch, tmp_path, rule_file):
    semgrep = Semgrep(monkeypatch, rule_file)
    monkeypatch.setattr(trial_run, "RULES_PATH", tmp_path / "missing.yaml")
    assert trial_run.KEY not in _on(tmp_path)["flow_coverage"]
    assert set(semgrep.configs()) == {CODE, FLOW}


# --- the run ------------------------------------------------------------------------


@pytest.mark.parametrize("runs", RUNS)
def test_the_run_comes_after_every_run_that_counts(monkeypatch, tmp_path, rule_file, runs):
    semgrep = Semgrep(monkeypatch, rule_file)
    _on(tmp_path, runs)
    configs = semgrep.configs()
    first = configs.index(rule_file)

    assert set(configs[:first]) == {CODE, FLOW} and set(configs[first:]) == {rule_file}
    # Both runs that count had their second try for the slow script before it.
    assert sum(SECOND_TRY_ARGS[0] in command for command in semgrep.commands[:first]) == 2


@pytest.mark.parametrize("runs", RUNS)
def test_each_run_gets_its_own_rule_file_and_no_other(monkeypatch, tmp_path, rule_file, runs):
    semgrep = Semgrep(monkeypatch, rule_file)
    _on(tmp_path, runs)
    for command in semgrep.commands:
        assert [part for part in command if part in (CODE, FLOW, rule_file)] == [command[2]]


@pytest.mark.parametrize("trial", ["matches", "late"])
def test_the_run_gets_no_second_try(monkeypatch, tmp_path, rule_file, trial):
    semgrep = Semgrep(monkeypatch, rule_file, trial)
    record = _on(tmp_path)["flow_coverage"][trial_run.KEY]
    assert not [c for c in semgrep.commands if c[2] == rule_file and SECOND_TRY_ARGS[0] in c]
    assert record["incomplete"] == (["background.js", "content.js", "slow.js"] if trial == "late" else ["slow.js"])
    assert record["incomplete_files"] == len(record["incomplete"])


def test_the_run_gets_the_scripts_that_the_data_flow_rules_get(monkeypatch, tmp_path, rule_file):
    semgrep = Semgrep(monkeypatch, rule_file)
    files = {**FILES, "content.js": SOURCE * 60}
    record = _on(tmp_path, files=files, flow_max_file_size_kb=1)["flow_coverage"][trial_run.KEY]

    def given(config):
        return {Path(part).name for c in semgrep.commands if c[2] == config for part in c if part.endswith(".js")}

    assert given(rule_file) == given(FLOW) == {"slow.js", "background.js"}
    assert record["files"] == 2


def test_no_script_within_the_size_cap_means_a_run_without_semgrep(monkeypatch, tmp_path, rule_file):
    semgrep = Semgrep(monkeypatch, rule_file)
    files = dict.fromkeys(FILES, SOURCE * 60)
    record = _on(tmp_path, files=files, flow_max_file_size_kb=1)["flow_coverage"][trial_run.KEY]
    assert rule_file not in semgrep.configs()
    assert (record["files"], record["failed"], record["notes"]) == (0, False, [])


# --- the record ---------------------------------------------------------------------


def test_what_the_rules_match_is_noted(monkeypatch, tmp_path, rule_file):
    Semgrep(monkeypatch, rule_file)
    record = _on(tmp_path)["flow_coverage"][trial_run.KEY]

    assert record["notes"] == [
        {
            "rule_id": rule_id, "count": 2,
            "examples": [{"file": "background.js", "line": n + 1}, {"file": "content.js", "line": n + 1}],
        }
        for n, rule_id in enumerate(ON_TRIAL)
    ]
    assert record["failed"] is False and record["files"] == 3
    assert type(record["seconds"]) is float and record["seconds"] >= 0


def test_a_note_names_file_and_line_and_holds_no_code():
    where = {"line": 7, "col": 1, "offset": 70}
    finding = {
        "check_id": ON_TRIAL[0], "path": "/x/a.js", "start": where, "end": where,
        "extra": {"lines": SOURCE, "message": "sends " + SOURCE, "metavars": {"$X": {"abstract_content": SOURCE}}},
    }
    record = trial_run.record(
        {"a.js": [finding] * (MAX_EXAMPLES + 5), "/error": [{"detail": SOURCE}], "b.js": None},
        frozenset(ON_TRIAL), files=2, seconds=0.25, failed=False, incomplete=[],
    )
    (note,) = record["notes"]

    assert note["count"] == MAX_EXAMPLES + 5 and note["examples"] == [{"file": "a.js", "line": 7}] * MAX_EXAMPLES
    assert set(record) == {"failed", "files", "incomplete_files", "incomplete", "seconds", "notes"}
    assert "secret" not in json.dumps(record)


def test_only_the_rules_of_the_file_with_an_id_on_trial_are_noted(monkeypatch, tmp_path, rule_file):
    Semgrep(monkeypatch, rule_file)
    noted = [note["rule_id"] for note in _on(tmp_path)["flow_coverage"][trial_run.KEY]["notes"]]
    assert noted == ON_TRIAL
    # An id that the rule file does not hold is not noted either.
    record = trial_run.record(
        {"a.js": [_at("trial.unknown.sent_out", "a.js", 1)]}, frozenset(ON_TRIAL),
        files=1, seconds=0, failed=False, incomplete=[],
    )
    assert record["notes"] == []


def test_the_names_of_many_unfinished_scripts_stop_at_a_limit():
    names = [f"s{n:04}.js" for n in range(trial_run.MAX_FILES + 30)]
    record = trial_run.record({}, frozenset(), files=len(names), seconds=0, failed=False, incomplete=names[::-1])
    assert record["incomplete_files"] == len(names) and record["incomplete"] == names[: trial_run.MAX_FILES]


@pytest.mark.parametrize("trial", ["fails", "breaks"])
def test_a_run_that_fails_says_so_and_holds_no_text_of_the_failure(monkeypatch, tmp_path, rule_file, trial):
    Semgrep(monkeypatch, rule_file, trial)
    record = _on(tmp_path)["flow_coverage"][trial_run.KEY]
    assert (record["failed"], record["notes"], record["incomplete"]) == (True, [], [])
    assert "secret" not in json.dumps(record)


def test_a_run_that_raises_fails_alone(monkeypatch, tmp_path, rule_file):
    Semgrep(monkeypatch, rule_file)
    off, _ = _without_the_record(_analyze(tmp_path))
    scan = JavaScriptAnalyzer._scan

    def raising(self, files, extension_dir, as_script, config=None):
        if config == rule_file:
            raise RuntimeError(SOURCE)
        return scan(self, files, extension_dir, as_script, config=config)

    monkeypatch.setattr(JavaScriptAnalyzer, "_scan", raising)
    on, record = _without_the_record(_on(tmp_path))

    assert (record["failed"], record["notes"], record["incomplete"]) == (True, [], [])
    assert "secret" not in json.dumps(record)
    assert on == off


def test_a_rule_file_that_is_no_text_fails_the_run_alone(monkeypatch, tmp_path, rule_file):
    Semgrep(monkeypatch, rule_file)
    off, _ = _without_the_record(_analyze(tmp_path))
    Path(rule_file).write_bytes(b"rules:\n- id: \xff\xfe\n")
    on, record = _without_the_record(_on(tmp_path))

    assert (record["failed"], record["notes"], record["incomplete"]) == (True, [], [])
    assert on == off


# --- nothing else changes -----------------------------------------------------------


@pytest.mark.parametrize("trial", ["matches", "nothing", "late", "fails", "breaks"])
@pytest.mark.parametrize("runs", RUNS)
def test_the_rest_of_the_scan_is_the_same_with_and_without_the_run(monkeypatch, tmp_path, rule_file, runs, trial):
    Semgrep(monkeypatch, rule_file, trial)
    off, none = _without_the_record(_analyze(tmp_path, runs))
    on, record = _without_the_record(_on(tmp_path, runs))

    assert none is None and record is not None
    # Findings, errors, coverage, the roles, the record per script and the slow rules.
    assert on == off
    assert off["sast_findings"]["content.js"] and off["flow_findings"]["content.js"]
    assert off["flow_coverage"]["roles"] and off["flow_coverage"]["traced"]
    assert off["rule_timeouts"]["flow"]["by_rule"] and off["flow_coverage"]["incomplete"] == ["slow.js"]
    assert off["scan_error"] is False


def test_matches_of_rules_on_trial_enter_no_list_of_findings(monkeypatch, tmp_path, rule_file):
    Semgrep(monkeypatch, rule_file)
    result, _ = _without_the_record(_on(tmp_path))
    assert not [rule_id for rule_id in ON_TRIAL + ["other.rule"] if rule_id in json.dumps(result)]
    for rule in MISPLACED:
        assert [f["check_id"] for f in result["flow_findings"]["content.js"]].count(rule) <= 1


def _outcome(javascript, **more):
    return crafted_scan.scan(MANIFEST, javascript=javascript, **more)


@pytest.mark.parametrize("trial", ["matches", "late", "fails"])
def test_a_scan_is_decided_the_same_with_and_without_the_run(monkeypatch, tmp_path, rule_file, trial):
    Semgrep(monkeypatch, rule_file, trial)
    off, on = _outcome(_analyze(tmp_path)), _outcome(_on(tmp_path))
    for part in ("verdict", "row", "areas", "signals", "matched", "conditions", "deciding"):
        assert getattr(on, part) == getattr(off, part), part
    assert on.bundle["decision"] == off.bundle["decision"]


# Notes that a reader could take for findings that count: each is named like a rule that does.
LOOKALIKES = [
    {"rule_id": trial_run.RULE_PREFIX + rule_id.split(".", 1)[1], "count": 3, "examples": [{"file": name, "line": 1}]}
    for rule_id, name in zip(RULES[str(FLOW_RULES_PATH)] + RULES[str(BUNDLED_RULES_PATH)], ["content.js", "background.js"] * 3)
]


@pytest.mark.parametrize("found", ["nothing", "a traced flow", "a rule that blocks"])
def test_a_note_moves_nothing(found):
    rules = {"nothing": ([], []), "a traced flow": ([], [RULES[FLOW][0]]), "a rule that blocks": ([RULES[CODE][0]], [])}
    findings, flows = ([crafted_scan.raw_finding(rule) for rule in ids] for ids in rules[found])

    def outcome(notes):
        javascript = crafted_scan.analyzer_output(findings, flows, files=2)
        if notes is not None:
            javascript["flow_coverage"][trial_run.KEY] = {"failed": False, "files": 2, "notes": notes}
        return crafted_scan.scan(javascript=javascript)

    plain, noted = outcome(None), outcome(LOOKALIKES)
    for part in ("verdict", "row", "areas", "signals", "matched", "conditions", "deciding"):
        assert getattr(noted, part) == getattr(plain, part), part


# --- where the notes go -------------------------------------------------------------

TODAY = [{"rule_id": REDIRECT_TO_ADDRESS, "count": 1, "examples": [{"file": "rules.json", "rule": 1}]}]


@pytest.mark.parametrize("before", [[], TODAY], ids=["empty", "a note of the manifest"])
def test_the_notes_join_the_notes_of_the_package(monkeypatch, tmp_path, rule_file, before):
    Semgrep(monkeypatch, rule_file)
    off = _outcome(_analyze(tmp_path), package_notes=before).bundle["facts"]["package_notes"]
    on = _outcome(_on(tmp_path), package_notes=before).bundle["facts"]["package_notes"]

    assert off == before
    assert on[: len(before)] == before
    assert [note["rule_id"] for note in on[len(before):]] == ON_TRIAL


def test_notes_of_the_package_that_were_not_recorded_stay_not_recorded(monkeypatch, tmp_path, rule_file):
    Semgrep(monkeypatch, rule_file)
    assert _outcome(_on(tmp_path), package_notes=None).bundle["facts"]["package_notes"] is None


def test_a_run_that_notes_nothing_leaves_the_notes_of_the_package_as_they_are(monkeypatch, tmp_path, rule_file):
    Semgrep(monkeypatch, rule_file, "nothing")
    for before in (None, [], TODAY):
        assert _outcome(_on(tmp_path), package_notes=before).bundle["facts"]["package_notes"] == before


def _names(value):
    """Every key and every text in a served answer, at any depth."""
    if isinstance(value, dict):
        return set(value).union(*(_names(child) for child in value.values()))
    if isinstance(value, list):
        return set().union(*(_names(child) for child in value))
    return {value} if isinstance(value, str) else set()


CLOCKS = ("created_at", "triggered_at", "timestamp", "extracted_at")


def _no_clocks(value):
    """A served answer without the times at which its parts were made."""
    if isinstance(value, dict):
        return {k: _no_clocks(v) for k, v in value.items() if k not in CLOCKS}
    return [_no_clocks(child) for child in value] if isinstance(value, list) else value


def _served(bundle, javascript):
    report = {"governance_bundle": bundle, "summary": {"governance_bundle": bundle}, "sast_results": javascript}
    return {
        "report": strip_report(report),
        "list": strip_rows({"scans": [report]}, "scans"),
        "batch": strip_batch({"a": report}),
        "enforcement": strip_enforcement({"bundle": bundle}),
    }


def test_no_served_answer_holds_a_note_of_a_rule_on_trial(monkeypatch, tmp_path, rule_file):
    Semgrep(monkeypatch, rule_file)
    javascript = _on(tmp_path)
    bundle = _outcome(javascript, package_notes=TODAY).bundle
    stored = json.dumps([bundle, javascript], default=str)
    assert trial_run.KEY in stored and all(rule_id in stored for rule_id in ON_TRIAL)

    for form, answer in _served(bundle, javascript).items():
        names = _names(answer)
        assert trial_run.KEY not in names, form
        assert not [name for name in names if name.startswith(trial_run.RULE_PREFIX)], form
        assert "trial." not in json.dumps(answer, default=str), form
        # The notes of the manifest are served as before.
        assert REDIRECT_TO_ADDRESS in names, form


def test_what_is_served_without_the_run_is_what_was_served_before(monkeypatch, tmp_path, rule_file):
    Semgrep(monkeypatch, rule_file)
    off, on = _analyze(tmp_path), _on(tmp_path)
    for notes in (None, [], TODAY):
        before = _served(_outcome(off, package_notes=notes).bundle, off)
        after = _served(_outcome(on, package_notes=notes).bundle, on)
        assert _no_clocks(json.loads(json.dumps(after, default=str))) == _no_clocks(
            json.loads(json.dumps(before, default=str))
        )
        facts = before["report"]["governance_bundle"]["facts"]
        assert facts["package_notes"] == notes


# --- names --------------------------------------------------------------------------


def _name_faults(on_trial, counted):
    """What is wrong with the ids of rules on trial, beside the ids of the rules that count."""
    read_by_gates = set().union(*code_map.GATE_LISTS.values(), gates._PM_ANY_SEND, {gates._FLOW_TO_EXTENSION})
    named = set().union(*NAMED_SIGNAL_RULES.values())
    faults = []
    for rule_id in on_trial:
        if not rule_id.startswith(trial_run.RULE_PREFIX) or rule_id.startswith(sast.FLOW_RULE_PREFIX):
            faults.append((rule_id, "prefix"))
        if code_map.suffix(rule_id) in read_by_gates:
            faults.append((rule_id, "a gate reads this name"))
        if rule_id in named:
            faults.append((rule_id, "named for a signal"))
        # Semgrep can put a path in front of an id, so no id may end in another one.
        if any(rule_id.endswith("." + other) or other.endswith("." + rule_id) for other in counted):
            faults.append((rule_id, "ends like a rule that counts"))
    return faults


def test_the_ids_of_the_bundled_rules_on_trial_cannot_be_taken_for_rules_that_count():
    counted = set(code_map.code_rules())
    on_trial = sast.rule_ids(str(Path(sast.FLOW_RULES_PATH).with_name("trial_flow_semgrep_rules.yaml")))
    assert _name_faults(on_trial, counted) == []
    assert not on_trial & counted


MISLEADING = [
    (sast.FLOW_RULE_PREFIX + "password.sent_out", "prefix"),
    ("password.sent_out", "prefix"),
    *((f"trial.password.{name}", "a gate reads this name") for name in sorted(gates._FLOW_TO_NETWORK)),
    (f"trial.page.{gates._FLOW_TO_EXTENSION}", "a gate reads this name"),
    (f"trial.call.{code_map.suffix(outside_calls.RULE['id'])}", "a gate reads this name"),
    (trial_run.RULE_PREFIX + RULES[str(FLOW_RULES_PATH)][0], "ends like a rule that counts"),
]


@pytest.mark.parametrize("rule_id, fault", MISLEADING, ids=[fault + str(n) for n, (_, fault) in enumerate(MISLEADING)])
def test_a_misleading_id_is_found(rule_id, fault):
    assert (rule_id, fault) in _name_faults([rule_id], set(code_map.code_rules()))
    assert _name_faults(ON_TRIAL, set(code_map.code_rules())) == []


def test_only_the_code_that_makes_carries_and_leaves_out_the_record_names_it():
    named = {
        path.relative_to(code_map.SRC).as_posix()
        for path in code_map.SRC.rglob("*.py")
        if "trial_run" in path.read_text(encoding="utf-8") or '"on_trial"' in path.read_text(encoding="utf-8")
    }
    assert named == {
        "core/analyzers/trial_run.py",
        # The rule for the value of a password field says in the same way which scripts it needs.
        "core/analyzers/password_run.py",
        "core/analyzers/sast.py",
        "workflow/governance_nodes.py",
        "api/retired_score_fields.py",
    }
