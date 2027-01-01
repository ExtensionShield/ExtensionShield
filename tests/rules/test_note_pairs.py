"""Each rule on trial of the manifest step against a harmful example and a harmless twin.

ADR 0008, §2.6 and §2.10. The pairs are small packages (tests/rules/note_cases.py),
read by the manifest step and decided by the governance step a scan uses. A rule on
trial is recorded, and nothing it records may move a result. The data-flow rules on
trial have their pairs in tests/rules/trial_pairs (test_trial_flow_pairs.py).
"""

import json

import pytest

from extension_shield.workflow.nodes import manifest_parser_node
from tests.rules import code_map
from tests.rules.crafted_scan import MANIFEST, scan
from tests.rules.note_cases import NOTES

ROWS = {row["id"]: row for row in code_map.load_register()["rules"]}
# What fills the notes in, carries them, stores them and leaves some out of served reports.
# Nothing else may name them.
CARRIERS = {
    "api/retired_score_fields.py",
    "core/analyzers/trial_run.py",
    "core/package_notes.py",
    "governance/facts_builder.py",
    "governance/schemas.py",
    "workflow/governance_nodes.py",
    "workflow/nodes.py",
    "workflow/state.py",
}


def _scan(package, root):
    files = {"manifest.json": json.dumps({**MANIFEST, **package["manifest"]}), **package["files"]}
    for name, text in files.items():
        (root / name).write_text(text, encoding="utf-8")
    read = manifest_parser_node({"extension_dir": str(root)}).update
    return scan(read["manifest_data"], package_notes=read["package_notes"])


def _noted(outcome):
    return {note["rule_id"] for note in outcome.bundle["facts"]["package_notes"]}


def test_every_rule_on_trial_has_a_pair():
    on_trial = {rule_id for rule_id, row in ROWS.items() if row["status"] == "trial"}
    assert set(code_map.TRIAL_RULES) == on_trial
    assert set(NOTES) == on_trial - set(code_map.TRIAL_FLOW_RULES)
    for rule_id in NOTES:
        assert ROWS[rule_id]["fixtures"] == "tests/rules/note_cases.py", rule_id


@pytest.mark.parametrize("rule_id", sorted(NOTES))
def test_the_harmful_example_is_noted(rule_id, tmp_path):
    assert _noted(_scan(NOTES[rule_id][0], tmp_path)) == {rule_id}


@pytest.mark.parametrize("rule_id", sorted(NOTES))
def test_the_harmless_twin_does_what_the_register_says(rule_id, tmp_path):
    hit = rule_id in _noted(_scan(NOTES[rule_id][1], tmp_path))
    assert ROWS[rule_id]["twin"] == ("matches" if hit else "quiet")


@pytest.mark.parametrize("side", [0, 1])
@pytest.mark.parametrize("rule_id", sorted(NOTES))
def test_a_note_moves_nothing(rule_id, side, tmp_path):
    outcome, empty = _scan(NOTES[rule_id][side], tmp_path), scan()
    for part in ("verdict", "row", "areas", "signals", "matched", "conditions", "deciding"):
        assert getattr(outcome, part) == getattr(empty, part), part


def test_nothing_that_decides_names_the_notes():
    named = {
        path.relative_to(code_map.SRC).as_posix()
        for path in code_map.SRC.rglob("*.py")
        if "package_notes" in path.read_text(encoding="utf-8")
    }
    assert named == CARRIERS
