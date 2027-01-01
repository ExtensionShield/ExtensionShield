"""Each data-flow rule on trial against harmful examples and harmless twins, on real Semgrep.

ADR 0008, §2.6 and §2.10. The pairs are in tests/rules/trial_pairs/<rule id>/: bad.js and
harmless.js, and one more pair for each further way to write the read that the rule
follows. A scan runs these rules only where its settings turn them on, so the scan here
turns them on for itself. What a rule matches is noted, and a note changes nothing else.
No package is downloaded and no network is used.
"""

import re
import shutil
from pathlib import Path

import pytest

from extension_shield.core.analyzers import sast, trial_run
from extension_shield.core.analyzers.sast import JavaScriptAnalyzer
from tests.rules import code_map
from tests.rules.crafted_scan import scan

PAIRS = Path(__file__).resolve().parent / "trial_pairs"
ROWS = {row["id"]: row for row in code_map.load_register()["rules"]}
ON_TRIAL = sorted(code_map.TRIAL_FLOW_RULES)
SCRIPTS = {f"{path.parent.name}/{path.name}": path for path in sorted(PAIRS.glob("*/*.js"))}
requires_semgrep = pytest.mark.skipif(not JavaScriptAnalyzer._is_semgrep_installed(), reason="semgrep not installed")


def _analyze(root, *, on_trial):
    """Run the real analyzer on one package of every example, with or without the rules on trial."""
    for name, source in SCRIPTS.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
    manifest = {
        "manifest_version": 3, "name": "Tool", "version": "1.0",
        "content_scripts": [{"matches": ["https://site.example/*"], "js": sorted(SCRIPTS)}],
    }
    analyzer = JavaScriptAnalyzer()
    scanning = {**analyzer.sast_config["scanning"], trial_run.SWITCH: on_trial}
    analyzer.sast_config = {**analyzer.sast_config, "scanning": scanning}
    return analyzer.analyze(str(root), manifest=manifest)


@pytest.fixture(scope="module")
def scans(tmp_path_factory):
    """The same package scanned as the bundled settings say, and with the rules on trial."""
    root = tmp_path_factory.mktemp("trial-pairs") / "package"
    return _analyze(root, on_trial=False), _analyze(root, on_trial=True)


@pytest.fixture(scope="module")
def noted(scans):
    """{file: {rule id}} of the notes, none of them cut short."""
    found = {}
    for note in scans[1]["flow_coverage"][trial_run.KEY]["notes"]:
        assert note["count"] == len(note["examples"])
        for example in note["examples"]:
            found.setdefault(example["file"], set()).add(note["rule_id"])
    return found


@pytest.fixture(scope="module")
def every_script(tmp_path_factory):
    """The package scanned with the rules on trial, each of them over every script."""
    root = tmp_path_factory.mktemp("trial-pairs-every-script") / "package"
    with pytest.MonkeyPatch.context() as patch:
        patch.setattr(trial_run, "check", lambda rule: None)
        return _analyze(root, on_trial=True)


def _sides(rule_id, side):
    return sorted(path.name for path in (PAIRS / rule_id).glob(f"{side}*.js"))


# The rules on trial that say which scripts they need.
ASKING = sorted(rule_id for rule_id, rule in code_map.TRIAL_FLOW_RULES.items() if trial_run.check(rule))


def test_every_data_flow_rule_on_trial_has_a_row_and_a_pair():
    assert ON_TRIAL and {path.name for path in PAIRS.iterdir() if path.is_dir()} == set(ON_TRIAL)
    for rule_id in ON_TRIAL:
        row = ROWS[rule_id]
        assert (row["status"], row["evidence"], row["today"], row["claims"]) == ("trial", "flow", "none", {})
        assert code_map.ROOT / row["fixtures"] == PAIRS / rule_id
        names = {path.name for path in (PAIRS / rule_id).iterdir()}
        assert {"bad.js", "harmless.js"} <= names
        assert all(re.fullmatch(r"(bad|harmless)(-[a-z-]+)?\.js", name) for name in names), names
        # Each harmful example has its harmless twin.
        assert [name[len("bad"):] for name in _sides(rule_id, "bad")] == [
            name[len("harmless"):] for name in _sides(rule_id, "harmless")
        ]


def test_a_rule_on_trial_is_no_rule_that_counts():
    assert not set(ON_TRIAL) & set(code_map.code_rules())
    assert sast.rule_ids(str(trial_run.RULES_PATH)) == frozenset(ON_TRIAL)
    assert code_map.TRIAL_RULE_FILE == trial_run.RULES_PATH
    for rule_id, rule in code_map.TRIAL_FLOW_RULES.items():
        assert rule_id.startswith(trial_run.RULE_PREFIX)
        assert rule["mode"] == "taint" and rule["metadata"]["category"] == "data-flow"
        assert set(rule["metadata"]) <= {"category", trial_run.CHECK}


def test_the_bundled_settings_leave_the_rules_on_trial_off():
    assert trial_run.enabled(JavaScriptAnalyzer().sast_config) is False


@requires_semgrep
def test_the_run_reads_every_example_to_the_end(scans):
    record = scans[1]["flow_coverage"][trial_run.KEY]
    assert (record["failed"], record["incomplete"], record["files"]) == (False, [], len(SCRIPTS))


@requires_semgrep
@pytest.mark.parametrize("rule_id", ON_TRIAL)
def test_each_harmful_example_is_noted_under_its_rule_and_no_other(noted, rule_id):
    for name in _sides(rule_id, "bad"):
        assert noted.get(f"{rule_id}/{name}") == {rule_id}, name


@requires_semgrep
@pytest.mark.parametrize("rule_id", ON_TRIAL)
def test_each_harmless_twin_does_what_the_register_says(noted, rule_id):
    for name in _sides(rule_id, "harmless"):
        hit = rule_id in noted.get(f"{rule_id}/{name}", set())
        assert ROWS[rule_id]["twin"] == ("matches" if hit else "quiet"), name


@requires_semgrep
def test_no_example_is_noted_under_the_rule_of_another_pair(noted):
    assert all(rules == {name.split("/")[0]} for name, rules in noted.items()), noted


@pytest.mark.parametrize("rule_id", ASKING)
def test_a_rule_that_says_which_scripts_it_needs_asks_for_each_of_its_harmful_examples(rule_id):
    ways = trial_run.check(code_map.TRIAL_FLOW_RULES[rule_id])
    texts = {name: SCRIPTS[f"{rule_id}/{name}"].read_bytes() for name in _sides(rule_id, "bad")}
    assert texts and [name for name, text in texts.items() if not trial_run.keeps(ways, text)] == []


@requires_semgrep
def test_a_rule_notes_in_the_scripts_it_needs_what_it_notes_in_all_of_them(scans, every_script):
    asked, every = scans[1]["flow_coverage"][trial_run.KEY], every_script["flow_coverage"][trial_run.KEY]

    assert trial_run.CHECK not in every and (every["failed"], every["incomplete"]) == (False, [])
    assert asked["notes"] == every["notes"] and asked["notes"]
    # The record names the rules that say which scripts they need, when there is one.
    told = asked.get(trial_run.CHECK, {"rules": []})["rules"]
    assert [entry["rule_id"] for entry in told] == ASKING
    for entry in told:
        own = len(list((PAIRS / entry["rule_id"]).glob("*.js")))
        # Its own examples, and not the examples of every other rule.
        assert own <= entry["given"] < len(SCRIPTS) and entry["given"] + entry["left_out"] == len(SCRIPTS)


def _places(findings):
    return {name: sorted((item["check_id"], item["start"]["line"]) for item in items) for name, items in findings.items()}


@requires_semgrep
def test_the_notes_change_nothing_else_in_the_scan(scans):
    off, on = scans
    assert trial_run.KEY not in off["flow_coverage"]
    assert {key: value for key, value in on["flow_coverage"].items() if key != trial_run.KEY} == off["flow_coverage"]
    for part in ("sast_findings", "flow_findings"):
        assert _places(on[part]) == _places(off[part]), part
    matched = {
        rule for part in ("sast_findings", "flow_findings") for items in _places(on[part]).values() for rule, _ in items
    }
    assert matched and not matched & set(ON_TRIAL)
    assert (on["coverage"], on["scan_error"]) == (off["coverage"], off["scan_error"])


@requires_semgrep
def test_a_scan_is_decided_the_same_with_and_without_the_notes(scans):
    off, on = (scan(javascript=result, package_notes=[]) for result in scans)
    for part in ("verdict", "row", "areas", "signals", "matched", "conditions", "deciding"):
        assert getattr(on, part) == getattr(off, part), part
    assert off.bundle["facts"]["package_notes"] == []
    assert {note["rule_id"] for note in on.bundle["facts"]["package_notes"]} == set(ON_TRIAL)
