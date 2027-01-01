"""The data-flow rule for the value of a password field has a rule file and a Semgrep call of its own.

The call comes after the data-flow rules of flow_semgrep_rules.yaml and their second
tries, gets only the scripts that the rule needs, and gets no second try. What it matches
joins the matches of the data-flow rules before the scan says where each script runs, so
a match counts as theirs do: Needs review at most. Whatever else happens in the call
stays in its own record, which is kept with the scan and left out of served reports.
"""

import json
import subprocess
from pathlib import Path

import pytest
import yaml

from extension_shield.api.retired_score_fields import strip_batch, strip_enforcement, strip_report, strip_rows
from extension_shield.core.analyzers import password_run, sast, trial_run
from extension_shield.core.analyzers.sast import (
    BUNDLED_RULES_PATH,
    FLOW_RULES_PATH,
    SECOND_TRY_ARGS,
    JavaScriptAnalyzer,
)
from extension_shield.scoring import gates
from extension_shield.worker import bundled
from tests.core.test_second_try import RULES, _at, _out_of_time
from tests.core.test_semgrep_arguments import RUNS
from tests.rules import crafted_scan

CODE, FLOW, PASSWORD = str(BUNDLED_RULES_PATH), str(FLOW_RULES_PATH), str(password_run.RULES_PATH)
(RULE_ID,) = sast.rule_ids(PASSWORD)
LIVE = RULES[FLOW][0]
# A read of a field by its name, which the rule needs, and scripts without one.
READ = "const typed = document.getElementById('password').value;\n"
QUIET = "const ready = true;\n"
CONTENT = {"content_scripts": [{"matches": ["https://site.example/*"], "js": ["content.js", "other.js"]}]}
MANIFEST = {"manifest_version": 3, "name": "Tool", "version": "1.0", **CONTENT}
FILES = {"content.js": READ, "other.js": QUIET}
NONE_GIVEN = {"failed": False, "files": 2, "given": 0, "left_out": 2, "incomplete_files": 0, "incomplete": []}


class Semgrep:
    """Stands in for Semgrep and keeps every command. ``call`` says how the call with the
    rule for a password value ends: "matches", "nothing", "late", "fails" or "breaks".
    With ``live`` the data-flow rules match in ``content.js`` too."""

    def __init__(self, monkeypatch, call="matches", live=False):
        self.call, self.live, self.commands = call, live, []
        monkeypatch.setattr(JavaScriptAnalyzer, "_is_semgrep_installed", staticmethod(lambda: True))
        monkeypatch.setattr(JavaScriptAnalyzer, "_resolve_semgrep_executable", staticmethod(lambda: "semgrep"))
        monkeypatch.setattr(sast.subprocess, "run", self.run)

    def run(self, command, **_):
        self.commands.append(command)
        config, targets = command[2], [part for part in command if part.endswith(".js")]
        results, errors = [], []
        if config == PASSWORD:
            if self.call == "breaks":
                raise OSError(READ)
            if self.call == "fails":
                return subprocess.CompletedProcess(command, 2, READ, READ)
            if self.call == "matches":
                # The rule, and two ids that are not in its rule file.
                results += [_at(rule, path, 1) for path in targets for rule in (RULE_ID, LIVE, "other.rule")]
            if self.call == "late":
                errors += [_out_of_time(RULE_ID, path) for path in targets]
        elif config == FLOW and self.live:
            results += [_at(LIVE, path, 1) for path in targets if Path(path).name == "content.js"]
        report = {"results": results, "errors": errors, "paths": {"scanned": targets}}
        return subprocess.CompletedProcess(command, 1 if results else 0, json.dumps(report), "")

    def configs(self):
        return [command[2] for command in self.commands]

    def given(self, config=PASSWORD):
        return sorted(Path(part).name for c in self.commands if c[2] == config for part in c if part.endswith(".js"))


def _analyze(root, runs="one batch", files=None, manifest=MANIFEST, **scanning):
    root.mkdir(exist_ok=True)
    for name, text in (files or FILES).items():
        (root / name).write_text(text, encoding="utf-8")
    analyzer = JavaScriptAnalyzer()
    analyzer.sast_config = {"scanning": {**RUNS[runs], **scanning}}
    return analyzer.analyze(str(root), manifest=manifest)


def _ids(result):
    return {rel: [item["check_id"] for item in items] for rel, items in result["flow_findings"].items()}


def _without_the_record(result):
    result = json.loads(json.dumps(result, default=str))
    record = result["flow_coverage"].pop(password_run.KEY, None)
    return result, record


# --- the call -----------------------------------------------------------------------


def test_the_rule_file_holds_one_rule_that_counts_as_a_data_flow_rule():
    assert RULE_ID.startswith(sast.FLOW_RULE_PREFIX) and not RULE_ID.startswith(trial_run.RULE_PREFIX)
    assert RULE_ID.rsplit(".", 1)[-1] in gates._FLOW_TO_NETWORK
    assert password_run.RULES_PATH.parent == FLOW_RULES_PATH.parent
    # Semgrep can put a path in front of an id, so no id may end in another one.
    others = sast.rule_ids(FLOW) | sast.rule_ids(CODE) | sast.rule_ids(str(trial_run.RULES_PATH))
    assert RULE_ID not in others
    assert not [other for other in others if other.endswith("." + RULE_ID) or RULE_ID.endswith("." + other)]


def test_a_semgrep_that_may_read_only_what_it_needs_may_read_the_rule_file():
    assert ("read_only_file", PASSWORD) in bundled.semgrep_runtime("semgrep")


@pytest.mark.parametrize("runs", RUNS)
def test_the_call_gets_the_rule_file_itself_and_only_the_scripts_that_the_rule_needs(monkeypatch, tmp_path, runs):
    semgrep = Semgrep(monkeypatch)
    record = _analyze(tmp_path, runs)["flow_coverage"][password_run.KEY]

    assert semgrep.given() == ["content.js"]
    assert semgrep.given(FLOW) == ["content.js", "other.js"]
    assert record == {**NONE_GIVEN, "given": 1, "left_out": 1}
    for command in semgrep.commands:
        assert [part for part in command if part in (CODE, FLOW, PASSWORD)] == [command[2]]


@pytest.mark.parametrize("runs", RUNS)
def test_the_call_comes_after_the_data_flow_rules_and_their_second_tries(monkeypatch, tmp_path, runs):
    semgrep = Semgrep(monkeypatch)
    semgrep_run = semgrep.run

    def slow_first(command, **more):
        ended = semgrep_run(command, **more)
        if command[2] != PASSWORD and SECOND_TRY_ARGS[0] not in command:
            report = json.loads(ended.stdout)
            report["errors"] = [
                _out_of_time(RULES[command[2]][0], path) for path in command if path.endswith("other.js")
            ]
            ended = subprocess.CompletedProcess(command, ended.returncode, json.dumps(report), "")
        return ended

    monkeypatch.setattr(sast.subprocess, "run", slow_first)
    _analyze(tmp_path, runs)
    configs = semgrep.configs()
    first = configs.index(PASSWORD)

    assert set(configs[:first]) == {CODE, FLOW} and set(configs[first:]) == {PASSWORD}
    assert sum(SECOND_TRY_ARGS[0] in command for command in semgrep.commands[:first]) == 2


def test_the_call_comes_before_the_rules_on_trial(monkeypatch, tmp_path):
    semgrep = Semgrep(monkeypatch)
    on_trial = tmp_path / "rules-on-trial.yaml"
    rule = {"id": "trial.first.sent_out", "message": "m", "severity": "WARNING", "languages": ["js"], "pattern": "f()"}
    on_trial.write_text(json.dumps({"rules": [rule]}), encoding="utf-8")
    monkeypatch.setattr(trial_run, "RULES_PATH", on_trial)
    _analyze(tmp_path / "package", trial_flow_rules_enabled=True)

    assert [config for config in semgrep.configs() if config in (PASSWORD, str(on_trial))] == [PASSWORD, str(on_trial)]


@pytest.mark.parametrize("runs", RUNS)
def test_when_the_rule_needs_no_script_of_the_package_no_call_starts(monkeypatch, tmp_path, runs):
    semgrep = Semgrep(monkeypatch)
    result = _analyze(tmp_path, runs, files={"content.js": QUIET, "other.js": "const value = field.password;\n"})

    assert PASSWORD not in semgrep.configs()
    # A script that the rule does not need counts as read by it.
    assert result["flow_coverage"][password_run.KEY] == NONE_GIVEN
    assert result["flow_findings"] == {}


@pytest.mark.parametrize("call", ["matches", "late"])
def test_the_call_gets_no_second_try(monkeypatch, tmp_path, call):
    semgrep = Semgrep(monkeypatch, call)
    record = _analyze(tmp_path)["flow_coverage"][password_run.KEY]

    assert not [c for c in semgrep.commands if c[2] == PASSWORD and SECOND_TRY_ARGS[0] in c]
    assert record["incomplete"] == (["content.js"] if call == "late" else [])


def test_a_script_over_the_size_cap_of_the_data_flow_rules_goes_to_no_call(monkeypatch, tmp_path):
    semgrep = Semgrep(monkeypatch)
    files = {"content.js": READ * 40, "other.js": READ}
    record = _analyze(tmp_path, files=files, flow_max_file_size_kb=1)["flow_coverage"][password_run.KEY]

    assert semgrep.given() == semgrep.given(FLOW) == ["other.js"]
    assert record == {**NONE_GIVEN, "files": 1, "given": 1, "left_out": 0}


@pytest.mark.parametrize("off", [{"flow_rules_enabled": False}, {"flow_max_file_size_kb": 0}])
def test_without_a_run_of_the_data_flow_rules_there_is_no_call_and_no_record(monkeypatch, tmp_path, off):
    semgrep = Semgrep(monkeypatch)
    result = _analyze(tmp_path, **off)

    assert result["flow_coverage"]["ran"] is False and password_run.KEY not in result["flow_coverage"]
    assert PASSWORD not in semgrep.configs()


def test_a_script_that_cannot_be_read_as_text_goes_to_the_rule(monkeypatch, tmp_path):
    semgrep = Semgrep(monkeypatch, "nothing")
    tmp_path.mkdir(exist_ok=True)
    (tmp_path / "content.js").write_bytes(b"\xff\xfe" + QUIET.encode("utf-16-le"))
    (tmp_path / "other.js").write_text(QUIET, encoding="utf-8")
    analyzer = JavaScriptAnalyzer()
    analyzer.sast_config = {"scanning": RUNS["one batch"]}
    analyzer.analyze(str(tmp_path), manifest=MANIFEST)

    assert semgrep.given() == ["content.js"]


def test_a_rule_that_cannot_say_which_scripts_it_needs_gets_them_all(monkeypatch, tmp_path):
    semgrep = Semgrep(monkeypatch, "nothing")
    rules = tmp_path / "rule.yaml"
    rule = {"id": RULE_ID, "message": "m", "severity": "WARNING", "languages": ["js"], "pattern": "f()",
            "metadata": {trial_run.CHECK: "every script"}}
    rules.write_text(json.dumps({"rules": [rule]}), encoding="utf-8")
    monkeypatch.setattr(password_run, "RULES_PATH", rules)
    record = _analyze(tmp_path / "package")["flow_coverage"][password_run.KEY]

    assert sorted(Path(part).name for c in semgrep.commands if c[2] == str(rules) for part in c if part.endswith(".js")) == [
        "content.js", "other.js",
    ]
    assert record == {**NONE_GIVEN, "given": 2, "left_out": 0}


# --- what it matches ----------------------------------------------------------------


@pytest.mark.parametrize("runs", RUNS)
def test_a_match_joins_the_matches_of_the_data_flow_rules(monkeypatch, tmp_path, runs):
    Semgrep(monkeypatch, live=True)
    result = _analyze(tmp_path, runs)

    # Only the rule of the rule file is kept, after what the data-flow rules found.
    assert _ids(result) == {"content.js": [LIVE, RULE_ID]}
    assert RULE_ID not in json.dumps(result["sast_findings"]) and "other.rule" not in json.dumps(result)


def test_a_match_is_kept_with_the_category_of_the_rule_and_without_its_list_of_scripts(monkeypatch, tmp_path):
    semgrep = Semgrep(monkeypatch)
    semgrep_run = semgrep.run
    (rule,) = yaml.safe_load(password_run.RULES_PATH.read_text(encoding="utf-8"))["rules"]
    assert set(rule["metadata"]) == {"category", trial_run.CHECK}

    def as_semgrep_reports_it(command, **more):
        """Semgrep puts the metadata of a rule into each of its matches."""
        ended = semgrep_run(command, **more)
        report = json.loads(ended.stdout)
        for item in report["results"]:
            item["extra"] = {**item["extra"], "message": "m", "metadata": rule["metadata"]}
        return subprocess.CompletedProcess(command, ended.returncode, json.dumps(report), "")

    monkeypatch.setattr(sast.subprocess, "run", as_semgrep_reports_it)
    result = _analyze(tmp_path)
    (match,) = result["flow_findings"]["content.js"]

    assert match["check_id"] == RULE_ID and match["extra"]["message"] == "m"
    assert match["extra"]["metadata"] == {"category": rule["metadata"]["category"]}
    assert trial_run.CHECK not in _names(result)


@pytest.mark.parametrize("extra", [None, {}, {"metadata": None}, {"metadata": {"category": "data-flow"}}, {"metadata": "m"}])
def test_a_match_without_the_list_is_kept_as_it_is(extra):
    item = {"check_id": RULE_ID} if extra is None else {"check_id": RULE_ID, "extra": extra}
    assert password_run.finding(item) is item


def test_without_a_match_the_matches_of_the_data_flow_rules_are_what_they_were(monkeypatch, tmp_path):
    Semgrep(monkeypatch, "nothing", live=True)
    assert _ids(_analyze(tmp_path)) == {"content.js": [LIVE]}


PLACES = {
    "a content script": (
        {"content_scripts": [{"matches": ["https://site.example/*"], "js": ["content.js"]}]}, "content.js", ["content"],
    ),
    "a page of the extension": ({"action": {"default_popup": "popup.html"}}, "popup.js", ["page"]),
    "the background script": ({"background": {"service_worker": "background.js"}}, "background.js", ["background"]),
}


@pytest.mark.parametrize("place", PLACES)
def test_a_match_that_is_the_only_one_of_a_scan_counts_wherever_the_script_runs(monkeypatch, tmp_path, place):
    more, script, roles = PLACES[place]
    manifest = {"manifest_version": 3, "name": "Tool", "version": "1.0", **more}
    files = {script: READ, "popup.html": '<script src="popup.js"></script>'} if script == "popup.js" else {script: READ}
    Semgrep(monkeypatch)
    found = _analyze(tmp_path / "found", files=files, manifest=manifest)
    Semgrep(monkeypatch, "nothing")
    quiet = _analyze(tmp_path / "quiet", files=files, manifest=manifest)

    assert _ids(found) == {script: [RULE_ID]} and quiet["flow_findings"] == {}
    # The scan says where the script runs, which it does only for a script with a finding.
    assert found["flow_coverage"]["roles"] == {script: roles} and "roles" not in quiet["flow_coverage"]

    declared = {"content_scripts": [], "background": None, **more}
    before = crafted_scan.scan(declared, javascript=quiet)
    after = crafted_scan.scan(declared, javascript=found)
    assert (before.verdict, after.verdict) == ("ALLOW", "NEEDS_REVIEW")
    assert after.areas == {**before.areas, "governance": "review"}
    assert "PURPOSE_MISMATCH.data_sent" in after.conditions - before.conditions


# --- the record ---------------------------------------------------------------------


def test_the_record_says_how_the_call_ended():
    names = [f"{n:03}.js" for n in range(trial_run.MAX_FILES + 5)]
    record = password_run.record(files=300, scripts=250, incomplete=list(reversed(names)), failed=False)

    assert record == {
        "failed": False, "files": 300, "given": 250, "left_out": 50,
        "incomplete_files": len(names), "incomplete": names[: trial_run.MAX_FILES],
    }


@pytest.mark.parametrize("call", ["fails", "breaks"])
def test_a_call_that_fails_says_so_and_holds_no_text_of_the_failure(monkeypatch, tmp_path, call):
    Semgrep(monkeypatch, call)
    result = _analyze(tmp_path)
    record = result["flow_coverage"][password_run.KEY]

    assert record == {**NONE_GIVEN, "failed": True, "given": 1, "left_out": 1}
    assert "getElementById" not in json.dumps(result, default=str)


@pytest.mark.parametrize("fault", ["the call raises", "the scripts cannot be told apart"])
def test_a_call_that_raises_fails_alone(monkeypatch, tmp_path, fault):
    Semgrep(monkeypatch, "nothing", live=True)
    quiet, _ = _without_the_record(_analyze(tmp_path))
    if fault == "the call raises":
        scan = JavaScriptAnalyzer._scan

        def raising(self, files, extension_dir, as_script, config=None):
            if config == PASSWORD:
                raise RuntimeError(READ)
            return scan(self, files, extension_dir, as_script, config=config)

        monkeypatch.setattr(JavaScriptAnalyzer, "_scan", raising)
    else:
        monkeypatch.setattr(trial_run, "_text", lambda path: (_ for _ in ()).throw(MemoryError(READ)))
    failed, record = _without_the_record(_analyze(tmp_path))

    assert record["failed"] is True and record["incomplete"] == []
    assert "getElementById" not in json.dumps(record)
    assert failed == quiet


@pytest.mark.parametrize("call", ["late", "fails", "breaks"])
@pytest.mark.parametrize("runs", RUNS)
def test_a_call_that_fails_or_does_not_finish_changes_nothing_else_in_the_scan(monkeypatch, tmp_path, runs, call):
    Semgrep(monkeypatch, "nothing", live=True)
    quiet, none = _without_the_record(_analyze(tmp_path, runs))
    Semgrep(monkeypatch, call, live=True)
    other, record = _without_the_record(_analyze(tmp_path, runs))

    assert none == {**NONE_GIVEN, "given": 1, "left_out": 1}
    assert record["failed"] is (call != "late") and record["incomplete_files"] == (call == "late")
    # Findings, errors, both coverages, the roles, the record per script and the slow rules.
    assert other == quiet
    assert quiet["flow_coverage"]["incomplete"] == [] and quiet["flow_coverage"]["traced"]["full"] == 2
    assert quiet["coverage"]["state"] == "complete" and quiet["scan_error"] is False
    assert quiet["rule_timeouts"]["flow"]["timeouts"] == 0


def test_a_scan_with_a_match_differs_only_in_the_match_and_the_place_of_its_script(monkeypatch, tmp_path):
    Semgrep(monkeypatch, "nothing", live=True)
    quiet, _ = _without_the_record(_analyze(tmp_path))
    Semgrep(monkeypatch, "matches", live=True)
    found, _ = _without_the_record(_analyze(tmp_path))

    assert [item["check_id"] for item in found["flow_findings"]["content.js"][1:]] == [RULE_ID]
    found["flow_findings"]["content.js"] = found["flow_findings"]["content.js"][:1]
    assert found == quiet


# --- what is served -----------------------------------------------------------------


def _names(value):
    """Every key in a served answer, at any depth."""
    if isinstance(value, dict):
        return set(value).union(*(_names(child) for child in value.values()))
    if isinstance(value, list):
        return set().union(*(_names(child) for child in value))
    return set()


def test_the_record_is_kept_with_the_scan_and_no_served_answer_holds_it(monkeypatch, tmp_path):
    Semgrep(monkeypatch)
    javascript = _analyze(tmp_path)
    bundle = crafted_scan.scan(CONTENT, javascript=javascript).bundle
    assert bundle["signal_pack"]["sast"]["flow_coverage"][password_run.KEY]["given"] == 1

    report = {"governance_bundle": bundle, "summary": {"governance_bundle": bundle}, "sast_results": javascript}
    served = {
        "report": strip_report(report),
        "list": strip_rows({"scans": [report]}, "scans"),
        "batch": strip_batch({"a": report}),
        "enforcement": strip_enforcement({"bundle": bundle}),
    }
    for form, answer in served.items():
        assert password_run.KEY not in _names(answer), form
    # The match itself is served, as every match of a data-flow rule.
    assert RULE_ID in json.dumps(served["report"], default=str)
