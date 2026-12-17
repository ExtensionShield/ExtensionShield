"""A Semgrep rule is recorded under its own id, whatever folder Semgrep starts in.

When the rule file lies under the folder Semgrep is started in, Semgrep puts the
dotted path from that folder to the rule file's folder in front of each id. The
scanner records the rule file's own id instead, so two scans of the same bytes
name the same rules on a developer machine, in the API image and anywhere else.
"""

import copy
import json
import subprocess
from pathlib import Path

import pytest
import yaml

from extension_shield.core.analyzers import sast
from extension_shield.core.analyzers.sast import (
    BUNDLED_RULES_PATH,
    JavaScriptAnalyzer,
    own_rule_id,
    rule_ids,
)

KNOWN = rule_ids(str(BUNDLED_RULES_PATH))
PREFIXES = (
    "",
    "src.extension_shield.config.",
    "extension_shield.config.",
    "Users.someone.Projects.Example..claude.worktrees.a-b.src.extension_shield.config.",
)


def _report(target, prefix, ids):
    return {
        "results": [
            {
                "check_id": prefix + rule,
                "path": target,
                "start": {"line": line, "col": 1},
                "end": {"line": line, "col": 2},
                "extra": {"severity": "WARNING", "message": "m", "lines": "x"},
            }
            for line, rule in enumerate(ids, start=1)
        ],
        "errors": [],
        "paths": {"scanned": [target]},
    }


def _decode(report, known=KNOWN):
    result = subprocess.CompletedProcess(
        args=[], returncode=1, stdout=json.dumps(report), stderr=""
    )
    return JavaScriptAnalyzer._decode_semgrep_result(
        result, [report["paths"]["scanned"][0]], None, known
    )


def test_the_bundled_rule_file_has_ids_and_none_is_the_dotted_tail_of_another():
    assert len(KNOWN) == len(yaml.safe_load(BUNDLED_RULES_PATH.read_text())["rules"])
    assert not [(a, b) for a in KNOWN for b in KNOWN if a != b and a.endswith("." + b)]
    assert sast.THIRD_PARTY_RULE in KNOWN


@pytest.mark.parametrize("prefix", PREFIXES)
def test_every_bundled_id_is_found_behind_any_folder_path(prefix):
    for rule in KNOWN:
        assert own_rule_id(prefix + rule, KNOWN) == rule


def test_an_id_that_names_no_rule_is_not_changed():
    assert own_rule_id("src.extension_shield.config.no.such.rule", KNOWN) is None
    assert own_rule_id("eval_newfunc", KNOWN) is None  # the last part alone is not a rule id
    assert own_rule_id("xbanking.obfuscation.eval_newfunc", KNOWN) is None  # no dot before the id


def test_an_id_two_rules_could_end_is_not_changed():
    assert own_rule_id("src.a.b", frozenset({"a.b", "src.a.b.c"})) == "a.b"
    assert own_rule_id("x.a.b", frozenset({"a.b", "x.a.b"})) == "x.a.b"
    assert own_rule_id("y.x.a.b", frozenset({"a.b", "x.a.b"})) is None


def test_the_same_report_gives_the_same_findings_behind_any_folder_path(tmp_path):
    target = str(tmp_path / "a.js")
    ids = sorted(KNOWN)[:5] + [sast.THIRD_PARTY_RULE]
    decoded = [_decode(_report(target, prefix, ids)) for prefix in PREFIXES]

    assert decoded[0]["results"] == _report(target, "", ids)["results"]
    for other in decoded[1:]:
        assert other == decoded[0]
    assert decoded[0]["unmatched_rule_ids"] == 0


def test_an_unknown_id_is_kept_as_reported_and_counted(tmp_path, caplog):
    target = str(tmp_path / "a.js")
    report = _report(target, "src.extension_shield.config.", [sorted(KNOWN)[0], "custom.unknown"])

    decoded = _decode(report)

    assert [f["check_id"] for f in decoded["results"]] == [
        sorted(KNOWN)[0],
        "src.extension_shield.config.custom.unknown",
    ]
    assert decoded["unmatched_rule_ids"] == 1
    assert "named no rule" in caplog.text


def test_without_the_rule_file_ids_are_kept_as_reported(tmp_path):
    target = str(tmp_path / "a.js")
    report = _report(target, "src.extension_shield.config.", sorted(KNOWN)[:2])

    decoded = _decode(copy.deepcopy(report), known=frozenset())

    assert decoded["results"] == report["results"]


def test_rule_ids_reads_the_file_again_when_it_changes(tmp_path):
    rules = tmp_path / "rules.yaml"
    rules.write_text("rules:\n  - id: one.rule\n")
    assert rule_ids(str(rules)) == {"one.rule"}
    rules.write_text("rules:\n  - id: one.rule\n  - id: two.rules.here\n")
    assert rule_ids(str(rules)) == {"one.rule", "two.rules.here"}
    assert rule_ids(str(tmp_path / "missing.yaml")) == frozenset()


def test_semgrep_is_given_the_rule_file_and_its_ids(monkeypatch, tmp_path):
    target = tmp_path / "a.js"
    target.write_text("1")

    def run(args, **kwargs):
        config = args[args.index("--config") + 1]
        assert config == str(BUNDLED_RULES_PATH)
        targets = [a for a in args if a.endswith(".js")]
        report = _report(
            targets[0],
            "src.extension_shield.config.",
            [sast.THIRD_PARTY_RULE, "c2.exfiltration.base64_encoded_data"],
        )
        return subprocess.CompletedProcess(
            args=args, returncode=1, stdout=json.dumps(report), stderr=""
        )

    monkeypatch.setattr(sast.subprocess, "run", run)
    found = JavaScriptAnalyzer._invoke_semgrep(
        "semgrep", [str(target)], str(BUNDLED_RULES_PATH), 30, frozenset()
    )

    assert [f["check_id"] for f in found["results"]] == [
        sast.THIRD_PARTY_RULE,
        "c2.exfiltration.base64_encoded_data",
    ]


def test_real_semgrep_records_the_same_ids_from_any_start_folder(monkeypatch, tmp_path):
    if not JavaScriptAnalyzer._resolve_semgrep_executable():
        pytest.skip("semgrep not installed")
    root = Path(BUNDLED_RULES_PATH).resolve().parents[3]
    if not (root / "src" / "extension_shield" / "config").is_dir():
        pytest.skip("not run from a source checkout")
    package = tmp_path / "package"
    package.mkdir()
    script = package / "background.js"
    script.write_text(
        "var c = document.cookie;\n"
        'var s = atob("aGVsbG8gd29ybGQgaGVsbG8gd29ybGQgaGVsbG8gd29ybGQ=");\n'
        "eval(s);\n"
    )
    elsewhere = tmp_path / "elsewhere"
    elsewhere.mkdir()

    seen = []
    for folder in (root, root / "src", elsewhere):
        monkeypatch.chdir(folder)
        found = JavaScriptAnalyzer._run_semgrep_batch_scan(
            [str(script)], str(package), config=str(BUNDLED_RULES_PATH)
        )
        assert "__sast_error__" not in found
        seen.append(sorted(f["check_id"] for f in found["background.js"]))

    assert seen[0], "the test file should match at least one rule"
    assert set(seen[0]) <= KNOWN
    assert seen[1] == seen[0]
    assert seen[2] == seen[0]
