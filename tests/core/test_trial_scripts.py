"""A data-flow rule on trial can say which scripts it needs, and gets a Semgrep call of its own for them.

The rule says it under ``scripts`` in its metadata: words, and names that a script holds
whole. The other rules of the file get every script in one call. A rule that says it in a
way that cannot be read gets every script too, and so does a script that cannot be read
as text. When no rule says it, the run is the one call that it was before.
"""

import json
import logging
import subprocess
import time
from pathlib import Path

import pytest
import yaml

from extension_shield.core.analyzers import password_run, sast, trial_run
from extension_shield.core.analyzers.sast import BUNDLED_RULES_PATH, FLOW_RULES_PATH, JavaScriptAnalyzer
from tests.core import test_trial_run
from tests.core.test_second_try import _at, _out_of_time
from tests.core.test_semgrep_arguments import RUNS
from tests.core.test_trial_run import MANIFEST, ON_TRIAL, SOURCE, _without_the_record

COUNTED = (str(BUNDLED_RULES_PATH), str(FLOW_RULES_PATH))
BUNDLED = trial_run.RULES_PATH
ASKING, OTHER = ON_TRIAL
# The rule asks for scripts with the word and one of the two lists of names.
ASKS = [{"words": "password", "names": [["value"], ["read", "field"]]}]
FILES = {
    "content.js": SOURCE + " send(field.value); // the Password",
    "background.js": "read(field); // password",
    "slow.js": "const passwords = values;",
    "other.js": "field.value = 1;",
}
NEEDED = ["background.js", "content.js"]


def _write(path, checks):
    rules = [
        {"id": rule_id, "message": "m", "severity": "WARNING", "languages": ["js"], "pattern": "f()",
         "metadata": {"category": "data-flow", **({trial_run.CHECK: checks[rule_id]} if rule_id in checks else {})}}
        for rule_id in ON_TRIAL
    ]
    path.write_text(json.dumps({"rules": rules}), encoding="utf-8")


@pytest.fixture(autouse=True)
def rule_file(monkeypatch, tmp_path):
    """A rule file on trial in place of the bundled one. Its first rule says which scripts it needs."""
    path = tmp_path / "rules-on-trial.yaml"
    _write(path, {ASKING: ASKS})
    monkeypatch.setattr(trial_run, "RULES_PATH", path)
    # The call of the rule for the value of a password field has tests of its own
    # (test_password_run.py). Here it gets no script.
    monkeypatch.setattr(password_run, "given", lambda config, files: [])
    return path


class Semgrep(test_trial_run.Semgrep):
    """Stands in for Semgrep. Of each call with rules on trial it keeps the rule file, the
    ids in it and the names of its scripts. Each of these rules matches line 1 of every
    script it gets, but ``slow.js``, which none finishes. A call with a rule of ``fails``
    fails, and each call takes ``seconds``."""

    def __init__(self, monkeypatch, rule_file, fails=(), seconds=0.0):
        super().__init__(monkeypatch, str(rule_file))
        self.fails, self.seconds, self.calls = set(fails), seconds, []

    def run(self, command, **more):
        config, targets = command[2], [part for part in command if part.endswith(".js")]
        if config in COUNTED:
            return super().run(command, **more)
        self.commands.append(command)
        ids = [rule["id"] for rule in yaml.safe_load(Path(config).read_text(encoding="utf-8"))["rules"]]
        self.calls.append((config, ids, sorted(Path(path).name for path in targets)))
        time.sleep(self.seconds)
        if self.fails & set(ids):
            return subprocess.CompletedProcess(command, 2, SOURCE, SOURCE)
        slow = [path for path in targets if Path(path).name == "slow.js"]
        results = [_at(rule, path, 1) for path in targets if path not in slow for rule in ids]
        errors = [_out_of_time(rule, path) for path in slow for rule in ids]
        report = {"results": results, "errors": errors, "paths": {"scanned": targets}}
        return subprocess.CompletedProcess(command, 1 if results else 0, json.dumps(report), "")

    def given(self, rule_id):
        """The scripts that the calls with this rule got, and how many calls got one of them twice."""
        names = [name for _, ids, names in self.calls if rule_id in ids for name in names]
        assert len(names) == len(set(names)), names
        return sorted(names)


def _scan(root, runs="one batch", files=None, on=True, **scanning):
    root.mkdir(exist_ok=True)
    for name, text in (files or FILES).items():
        (root / name).write_bytes(text if isinstance(text, bytes) else text.encode())
    analyzer = JavaScriptAnalyzer()
    analyzer.sast_config = {"scanning": {**RUNS[runs], trial_run.SWITCH: on, **scanning}}
    return analyzer.analyze(str(root), manifest=MANIFEST)


def _record(root, **more):
    return _scan(root, **more)["flow_coverage"][trial_run.KEY]


# --- which scripts a rule gets ------------------------------------------------------


@pytest.mark.parametrize("runs", RUNS)
def test_a_rule_that_says_which_scripts_it_needs_gets_those_and_the_others_get_all(
    monkeypatch, tmp_path, rule_file, runs
):
    semgrep = Semgrep(monkeypatch, rule_file)
    record = _record(tmp_path / "package", runs=runs)

    assert semgrep.given(ASKING) == NEEDED
    assert semgrep.given(OTHER) == sorted(FILES)
    # No call has both, and none is the rule file itself.
    assert all(ids in ([ASKING], [OTHER]) and config != str(rule_file) for config, ids, _ in semgrep.calls)
    assert record[trial_run.CHECK]["rules"] == [{"rule_id": ASKING, "given": 2, "left_out": 2}]
    assert record["files"] == len(FILES) and record["failed"] is False


def test_the_rules_that_get_every_script_come_first_in_one_call(monkeypatch, tmp_path, rule_file):
    semgrep = Semgrep(monkeypatch, rule_file)
    _record(tmp_path / "package")
    assert [(ids, names) for _, ids, names in semgrep.calls] == [([OTHER], sorted(FILES)), ([ASKING], NEEDED)]


def test_a_rule_notes_only_what_is_in_the_scripts_it_got(monkeypatch, tmp_path, rule_file):
    Semgrep(monkeypatch, rule_file)
    record = _record(tmp_path / "package")
    noted = {note["rule_id"]: [example["file"] for example in note["examples"]] for note in record["notes"]}

    assert noted == {ASKING: NEEDED, OTHER: ["background.js", "content.js", "other.js"]}
    assert record["incomplete"] == ["slow.js"] and record["incomplete_files"] == 1


def test_a_script_that_two_calls_did_not_finish_is_named_once(monkeypatch, tmp_path, rule_file):
    Semgrep(monkeypatch, rule_file)
    files = {**FILES, "slow.js": "send(field.value, password);"}
    record = _record(tmp_path / "package", files=files)
    assert record[trial_run.CHECK]["rules"][0]["given"] == 3
    assert record["incomplete"] == ["slow.js"] and record["incomplete_files"] == 1


def test_a_rule_that_needs_no_script_of_the_package_starts_no_call(monkeypatch, tmp_path, rule_file):
    semgrep = Semgrep(monkeypatch, rule_file)
    record = _record(tmp_path / "package", files=dict.fromkeys(FILES, "1;"))

    assert [ids for _, ids, _ in semgrep.calls] == [[OTHER]]
    assert record[trial_run.CHECK]["rules"] == [{"rule_id": ASKING, "given": 0, "left_out": len(FILES)}]
    assert record["failed"] is False and [note["rule_id"] for note in record["notes"]] == [OTHER]


def test_when_every_rule_says_which_scripts_it_needs_no_call_gets_them_all(monkeypatch, tmp_path, rule_file):
    _write(rule_file, {ASKING: ASKS, OTHER: [{"names": [["read"]]}]})
    semgrep = Semgrep(monkeypatch, rule_file)
    record = _record(tmp_path / "package")

    assert [(ids, names) for _, ids, names in semgrep.calls] == [([ASKING], NEEDED), ([OTHER], ["background.js"])]
    assert record[trial_run.CHECK]["rules"] == [
        {"rule_id": ASKING, "given": 2, "left_out": 2}, {"rule_id": OTHER, "given": 1, "left_out": 3},
    ]


def test_a_script_over_the_size_cap_goes_to_no_rule(monkeypatch, tmp_path, rule_file):
    semgrep = Semgrep(monkeypatch, rule_file)
    files = {**FILES, "content.js": FILES["content.js"] * 60}
    record = _record(tmp_path / "package", files=files, flow_max_file_size_kb=1)

    assert semgrep.given(ASKING) == ["background.js"] and "content.js" not in semgrep.given(OTHER)
    assert record["files"] == 3 and record[trial_run.CHECK]["rules"] == [{"rule_id": ASKING, "given": 1, "left_out": 2}]


def test_when_every_script_is_over_the_size_cap_none_is_read_and_no_call_starts(monkeypatch, tmp_path, rule_file):
    semgrep = Semgrep(monkeypatch, rule_file)
    monkeypatch.setattr(trial_run, "_text", lambda path: pytest.fail("a script was read"))
    files = {name: text * 100 for name, text in FILES.items()}
    record = _record(tmp_path / "package", files=files, flow_max_file_size_kb=1)

    assert semgrep.calls == []
    assert record == {
        "failed": False, "files": 0, "incomplete_files": 0, "incomplete": [], "seconds": record["seconds"], "notes": [],
    }


# --- the run as it was --------------------------------------------------------------


@pytest.mark.parametrize("runs", RUNS)
def test_when_no_rule_says_it_the_run_is_one_call_with_the_rule_file_itself(monkeypatch, tmp_path, rule_file, runs):
    _write(rule_file, {})
    semgrep = test_trial_run.Semgrep(monkeypatch, str(rule_file))
    monkeypatch.setattr(trial_run, "_text", lambda path: pytest.fail("a script was read"))
    monkeypatch.setattr(trial_run, "write", lambda rules, path: pytest.fail("a rule file was written"))
    record = _record(tmp_path / "package", runs=runs, files=test_trial_run.FILES)

    assert {command[2] for command in semgrep.commands} == {*COUNTED, str(rule_file)}
    assert set(record) == {"failed", "files", "incomplete_files", "incomplete", "seconds", "notes"}
    assert [note["rule_id"] for note in record["notes"]] == ON_TRIAL


def test_with_the_run_off_no_script_is_read_and_no_rule_file(monkeypatch, tmp_path, rule_file):
    semgrep = Semgrep(monkeypatch, rule_file)
    for name in ("parts", "_text", "_rules", "write", "check"):
        monkeypatch.setattr(trial_run, name, lambda *_, name=name: pytest.fail(name + " was called"))
    result = _scan(tmp_path / "package", on=False)

    assert trial_run.KEY not in result["flow_coverage"] and semgrep.calls == []
    assert {command[2] for command in semgrep.commands} == set(COUNTED)


@pytest.mark.parametrize("runs", RUNS)
def test_the_rest_of_the_scan_is_the_same_with_and_without_the_run(monkeypatch, tmp_path, rule_file, runs):
    Semgrep(monkeypatch, rule_file)
    off, none = _without_the_record(_scan(tmp_path / "package", runs=runs, on=False))
    on, record = _without_the_record(_scan(tmp_path / "package", runs=runs))

    assert none is None and record[trial_run.CHECK]["rules"]
    assert on == off
    assert off["sast_findings"]["content.js"] and off["flow_findings"]["content.js"]


# --- a rule that says it in a way that cannot be read -------------------------------


UNREADABLE = [
    "password", {"words": "password"}, [], [[]], ["password"], [{}], [{"word": "password"}],
    [{"words": "password", "name": [["value"]]}], [{"words": ""}], [{"words": 7}], [{"words": None}],
    [{"words": "pass(word"}], [{"words": "(?P<a>x)(?P<a>y)"}], [{"names": []}], [{"names": "value"}],
    [{"names": ["value"]}], [{"names": [[]]}], [{"names": [["value", 7]]}], [{"names": [["a value"]]}],
    [{"names": [["1value"]]}], [{"names": [[""]]}], [{"names": [["val.ue"]]}], [{"names": [[None]]}],
    [{"words": "password", "names": [["value"]]}, "password"], 0, False, True,
]


@pytest.mark.parametrize("said", UNREADABLE, ids=lambda said: json.dumps(said)[:40])
def test_a_rule_that_cannot_say_which_scripts_it_needs_gets_them_all(monkeypatch, tmp_path, rule_file, caplog, said):
    with pytest.raises(ValueError):
        trial_run.check({"id": ASKING, "metadata": {trial_run.CHECK: said}})
    _write(rule_file, {ASKING: said})
    semgrep = Semgrep(monkeypatch, rule_file)
    with caplog.at_level(logging.WARNING, logger=trial_run.__name__):
        record = _record(tmp_path / "package")

    # The run is the one call with the rule file itself, and it says nothing of scripts left out.
    assert [(config, names) for config, _, names in semgrep.calls] == [(str(rule_file), sorted(FILES))]
    assert trial_run.CHECK not in record and record["failed"] is False
    assert [note["rule_id"] for note in record["notes"]] == ON_TRIAL
    assert "cannot be read" in caplog.text and "password" not in caplog.text


def test_beside_a_rule_that_says_it_one_that_cannot_gets_every_script(monkeypatch, tmp_path, rule_file):
    _write(rule_file, {ASKING: ASKS, OTHER: [{"words": "pass(word"}]})
    semgrep = Semgrep(monkeypatch, rule_file)
    record = _record(tmp_path / "package")

    assert semgrep.given(OTHER) == sorted(FILES) and semgrep.given(ASKING) == NEEDED
    assert [entry["rule_id"] for entry in record[trial_run.CHECK]["rules"]] == [ASKING]


@pytest.mark.parametrize("rule", [{"id": ASKING}, {"id": ASKING, "metadata": None}, {"id": ASKING, "metadata": {}},
                                  {"id": ASKING, "metadata": {"category": "data-flow"}}, {"id": ASKING, "metadata": []},
                                  None, "rule", {"id": ASKING, "metadata": {trial_run.CHECK: None}}], ids=str)
def test_a_rule_that_says_nothing_has_nothing_to_read(rule):
    assert trial_run.check(rule) is None


@pytest.mark.parametrize(
    "written", [b"", b"rules: [", b"[]", b"{}", b"rules: 7", b"rules: [7]", b"rules:\n- id: \xff\xfe\n", None],
    ids=["empty", "broken", "a list", "no rules", "no list", "no rule", "no text", "a folder"],
)
def test_a_rule_file_that_cannot_be_read_here_goes_to_semgrep_as_it_is(tmp_path, rule_file, written):
    if written is None:
        rule_file.unlink()
        rule_file.mkdir()
    else:
        rule_file.write_bytes(written)
    assert trial_run.parts(str(rule_file), [str(tmp_path / "a.js")]) is None


# --- a script that cannot be read as text -------------------------------------------


def test_a_script_that_cannot_be_read_as_text_goes_to_every_rule(monkeypatch, tmp_path, rule_file):
    semgrep = Semgrep(monkeypatch, rule_file)
    files = {
        **FILES,
        "wide.js": "var x = 1;".encode("utf-16"),
        "zero.js": b"var x = '\x00';",
        "no-text.js": b"var x = '\xff\xfe\x80';",
        "no-text-needed.js": b"send(field.value, '\xff\xfe\x80 password');",
    }
    record = _record(tmp_path / "package", files=files)

    assert semgrep.given(ASKING) == sorted([*NEEDED, "wide.js", "zero.js", "no-text-needed.js"])
    assert record["failed"] is False and record[trial_run.CHECK]["rules"] == [
        {"rule_id": ASKING, "given": 5, "left_out": 3},
    ]


def test_a_script_that_is_gone_or_no_file_goes_to_every_rule(tmp_path, rule_file):
    (tmp_path / "folder.js").mkdir()
    (tmp_path / "plain.js").write_text("1;", encoding="utf-8")
    files = [str(tmp_path / name) for name in ("gone.js", "folder.js", "plain.js")]
    every, asking = trial_run.parts(str(rule_file), files)

    assert (every.rule_id, every.files) == (None, files)
    assert (asking.rule_id, asking.files) == (ASKING, files[:2])
    assert [rule["id"] for rule in every.rules] == [OTHER] and [rule["id"] for rule in asking.rules] == [ASKING]


def test_reading_the_scripts_cannot_fail_the_scan(monkeypatch, tmp_path, rule_file):
    Semgrep(monkeypatch, rule_file)
    off, _ = _without_the_record(_scan(tmp_path / "package", on=False))

    def raising(path):
        raise MemoryError(SOURCE)

    monkeypatch.setattr(trial_run, "_text", raising)
    on, record = _without_the_record(_scan(tmp_path / "package"))

    assert (record["failed"], record["notes"], record["incomplete"]) == (True, [], [])
    assert "secret" not in json.dumps(record) and on == off


# --- how the run ends ---------------------------------------------------------------


@pytest.mark.parametrize("fails", [ASKING, OTHER])
def test_one_call_that_fails_is_a_run_that_failed(monkeypatch, tmp_path, rule_file, fails):
    semgrep = Semgrep(monkeypatch, rule_file, fails=[fails])
    off, _ = _without_the_record(_scan(tmp_path / "package", on=False))
    on, record = _without_the_record(_scan(tmp_path / "package"))

    assert len(semgrep.calls) == 2 and (record["failed"], record["incomplete"]) == (True, [])
    # What the call that ended found is noted, as it is for a run in batches.
    assert [note["rule_id"] for note in record["notes"]] == [rule_id for rule_id in ON_TRIAL if rule_id != fails]
    assert "secret" not in json.dumps(record) and on == off


def test_a_rule_file_that_cannot_be_written_fails_the_run_alone(monkeypatch, tmp_path, rule_file):
    semgrep = Semgrep(monkeypatch, rule_file)
    off, _ = _without_the_record(_scan(tmp_path / "package", on=False))

    def raising(rules, path):
        raise OSError(SOURCE)

    monkeypatch.setattr(trial_run, "write", raising)
    on, record = _without_the_record(_scan(tmp_path / "package"))

    assert semgrep.calls == [] and (record["failed"], record["notes"]) == (True, [])
    assert "secret" not in json.dumps(record) and on == off


def test_the_rule_files_of_the_calls_are_gone_after_the_run(monkeypatch, tmp_path, rule_file):
    semgrep = Semgrep(monkeypatch, rule_file)
    _record(tmp_path / "package")
    written = {config for config, _, _ in semgrep.calls}
    assert len(written) == 2 and not any(Path(config).exists() or Path(config).parent.exists() for config in written)


def test_the_seconds_of_the_run_are_those_of_every_call_and_of_telling_the_scripts_apart(
    monkeypatch, tmp_path, rule_file
):
    Semgrep(monkeypatch, rule_file, seconds=0.2)
    text = trial_run._text

    def slow(path):
        time.sleep(0.05)
        return text(path)

    monkeypatch.setattr(trial_run, "_text", slow)
    record = _record(tmp_path / "package")

    # Four scripts told apart, then two calls.
    assert record[trial_run.CHECK]["seconds"] >= 0.2
    assert record["seconds"] >= record[trial_run.CHECK]["seconds"] + 0.4
    assert type(record[trial_run.CHECK]["seconds"]) is float


# --- what a rule says, and what it keeps --------------------------------------------


def _keeps(said, text):
    return trial_run.keeps(trial_run.check({"metadata": {trial_run.CHECK: said}}), text.encode())


@pytest.mark.parametrize("text", ["password", "PASSWORD", "my PassWord here", "x.passwordField", "ǅ password ǅ"])
def test_words_are_found_in_upper_and_lower_case_and_inside_a_longer_word(text):
    assert _keeps([{"words": "password"}], text)


@pytest.mark.parametrize("text", ["", "pass word", "the word", "passport"])
def test_a_script_without_the_words_is_not_kept(text):
    assert not _keeps([{"words": "password"}], text)


WHOLE = [
    "x.val()", "x.val ()", "x\n.val(", "x./* now */val()", "x?.val()", "x['val']()", "val", "a=val;", "-val+", "é.val",
]
NOT_WHOLE = ["interval", "value", "$val", "val2", "_val", "val$", "x.Val()", "VAL", "eval", "valid", "v al", "val_"]


@pytest.mark.parametrize("text", WHOLE)
def test_a_name_is_found_where_it_stands_whole(text):
    assert _keeps([{"names": [["val"]]}], text)


@pytest.mark.parametrize("text", NOT_WHOLE)
def test_a_name_inside_another_name_or_in_another_case_is_not_that_name(text):
    assert not _keeps([{"names": [["val"]]}], text)


def test_a_name_with_a_dollar_sign_is_a_name():
    assert _keeps([{"names": [["$field"]]}], "($field)") and not _keeps([{"names": [["$field"]]}], "a$field")


def test_one_list_of_names_must_be_held_in_full():
    said = [{"names": [["value", "querySelector"], ["val"]]}]
    assert _keeps(said, "a.querySelector(b).value") and _keeps(said, "b.val()")
    assert not _keeps(said, "a.value") and not _keeps(said, "a.querySelector(b)")


def test_a_way_with_words_and_names_needs_both_and_one_way_is_enough():
    said = [{"words": "password", "names": [["value"]]}, {"names": [["cookie"]]}]
    assert _keeps(said, "password.value") and _keeps(said, "document.cookie")
    assert not _keeps(said, "password") and not _keeps(said, "a.value")


# --- the rule file of a call --------------------------------------------------------


def test_a_written_rule_file_holds_the_rules_as_they_are_and_nothing_twice_by_reference(tmp_path):
    shared = [{"pattern": "send(...)"}, {"pattern": "$X.value = '\u00e9 # : {'"}]
    rules = [
        {"id": "trial.a.sent_out", "pattern-sinks": shared, "pattern-sources": shared, "options": {"a": True},
         "metadata": {trial_run.CHECK: [{"words": "pass(?![a-z])|pass(?=[is]\\s*\\])", "names": [["val"]]}]}},
    ]
    path = Path(trial_run.write(rules, tmp_path / "part.yaml"))
    text = path.read_text(encoding="utf-8")

    assert yaml.safe_load(text) == {"rules": rules}
    assert "&id" not in text and "*id" not in text
    assert list(yaml.safe_load(text)["rules"][0]) == list(rules[0])


def test_the_bundled_rules_are_written_as_they_are(tmp_path):
    rules = yaml.safe_load(BUNDLED.read_text(encoding="utf-8"))["rules"]
    for number, rule in enumerate(rules):
        path = trial_run.write([rule], tmp_path / f"part-{number}.yaml")
        assert yaml.safe_load(Path(path).read_text(encoding="utf-8")) == {"rules": [rule]}
        assert sast.rule_ids(path) == frozenset({rule["id"]})
