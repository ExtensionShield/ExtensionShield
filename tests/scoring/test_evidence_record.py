"""The evidence record of a scan (version 1).

One document holds what a verdict rests on: the package's bytes, how each
analyzer's run ended, what the decision table read and derived, the decision,
and a hash or version of every input that can move a verdict. These tests
show that it is the same for two scans of the same bytes, that any change to
it or to a pinned file is detected, that a verdict can be decided again from
it alone, and that a scan stored before it existed reads in the same shape.
"""

import copy
import enum
import hashlib
import inspect
import json
import shutil
from pathlib import Path
from types import SimpleNamespace

import pytest

import extension_shield
from extension_shield.core import analyzer_runs
from extension_shield.governance import evidence_record as er
from extension_shield.scoring import decision_table
from extension_shield.core.analyzers import sast
from extension_shield.scoring.decision import OrgPolicy
from extension_shield.workflow import governance_nodes, nodes
from extension_shield.workflow.governance_nodes import governance_node
from extension_shield.workflow.graph import build_graph
from scripts.scoring import evidence_bundles as eb
from tests.provider_stub import outside_network_refused, sample_package
from tests.scoring.test_evidence_bundles import BLOCK_STATE, REVIEW_STATE

PACKAGE = Path(extension_shield.__file__).parent
ENDED = "2026-01-01T00:00:00+00:00"
RUNS = [
    analyzer_runs.record(analyzer, "no_match", seconds=0.25) for analyzer in analyzer_runs.ANALYZERS
]
INTAKE = {
    "subject_id": "sha256:" + "5e" * 32,
    "sha256": "5e" * 32,
    "size_bytes": 4096,
    "source": "upload",
    "host": None,
    "hashed": "on_arrival",
}
# What differs between two scans of the same bytes, and nothing else.
SET_ASIDE = ("scan", "hashes", "duration_ms", "late")


def _sealed(state, **parts):
    """The record of a ready-made scan: the governance step's part, then sealed."""
    draft = governance_node(copy.deepcopy(state)).update["evidence_record"]
    return er.sealed(draft, **{"coordinator": er.LANGGRAPH, "runs": RUNS, "as_of": ENDED, **parts})


def _leaves(value, path=()):
    """Every value in a document that holds no other value, with its path."""
    if isinstance(value, dict) and value:
        for key, child in value.items():
            yield from _leaves(child, (*path, key))
    elif isinstance(value, list) and value:
        for index, child in enumerate(value):
            yield from _leaves(child, (*path, index))
    else:
        yield path, value


def _changed(record, path, value):
    """A copy of ``record`` with the value at ``path`` replaced."""
    out = copy.deepcopy(record)
    target = out
    for key in path[:-1]:
        target = target[key]
    target[path[-1]] = value
    return out


def _another(value):
    """A value of the same kind that is not ``value``."""
    if isinstance(value, bool):
        return not value
    if isinstance(value, int):
        return value + 1
    if isinstance(value, str):
        return value + "x"
    return "changed"


# --- the canonical form (RFC 8785) -------------------------------------------------------


def test_keys_are_ordered_by_their_utf16_code_units():
    """The example of RFC 8785 section 3.2.3: an emoji sorts before U+FB33."""
    document = {
        "\u20ac": "Euro Sign",
        "\r": "Carriage Return",
        "\ufb33": "Hebrew Letter Dalet With Dagesh",
        "1": "One",
        "\U0001f600": "Emoji: Grinning Face",
        "\u0080": "Control",
        "\u00f6": "Latin Small Letter O With Diaeresis",
    }

    text = er.canonical(document).decode("utf-8")

    assert [key for key, _ in json.loads(text, object_pairs_hook=list)] == [
        "\r",
        "1",
        "\u0080",
        "\u00f6",
        "\u20ac",
        "\U0001f600",
        "\ufb33",
    ]
    assert json.loads(text) == document


def test_strings_are_written_as_rfc_8785_writes_them():
    """The example of RFC 8785 section 3.2.2.2, and no escape beyond the required ones."""
    value = '\u20ac$\u000f\nA\'B"\\\\"/'

    assert er.canonical(value) == b'"\xe2\x82\xac$\\u000f\\nA\'B\\"\\\\\\\\\\"/"'
    assert er.canonical("\b\t\n\f\r\x1f\x7f\u2028<\u00e9>") == (
        b'"\\b\\t\\n\\f\\r\\u001f\x7f\xe2\x80\xa8<\xc3\xa9>"'
    )


def test_a_document_has_one_form_whatever_order_it_was_built_in():
    first = {"b": [1, {"d": None, "c": True}], "a": "text", "e": (2, 3)}
    second = {"e": [2, 3], "a": "text", "b": [1, {"c": True, "d": None}]}

    assert er.canonical(first) == er.canonical(second)
    assert er.canonical(first) == b'{"a":"text","b":[1,{"c":true,"d":null}],"e":[2,3]}'
    assert er.digest(first) == er.digest(second)


def test_whole_numbers_are_written_as_integers():
    assert er.canonical([0, -1, 7.0, -0.0, 2**53 - 1]) == b"[0,-1,7,0,9007199254740991]"


@pytest.mark.parametrize(
    "value",
    [1.5, float("nan"), float("inf"), 2**53, -(2**53), "\ud800", {"\udfff": 1}],
    ids=["fraction", "nan", "infinity", "too large", "too small", "lone surrogate", "bad key"],
)
def test_a_value_json_readers_disagree_on_is_refused_not_rounded(value):
    with pytest.raises(ValueError):
        er.canonical({"value": value})


@pytest.mark.parametrize("value", [{1: "a"}, {"a": {2, 3}}, {"a": b"bytes"}, {"a": object()}])
def test_a_value_that_is_not_json_is_refused(value):
    with pytest.raises(TypeError):
        er.canonical(value)


# --- the policy document as a data file ---------------------------------------------------


def test_the_policy_data_file_is_the_document_the_code_decides_with():
    """Run scripts/scoring/export_policy.py after a change to the policy document."""
    stored = er.POLICY_FILE.read_text(encoding="utf-8")

    assert stored == er.policy_document()
    assert decision_table.policy_sha256(json.loads(stored)) == decision_table.POLICY_SHA256
    assert decision_table.POLICY_VERSION.endswith(decision_table.POLICY_SHA256[:12])


def test_the_policy_hash_is_also_the_hash_of_its_rfc_8785_form():
    """Version 0's hash function is unchanged, and any RFC 8785 library reproduces it.

    That holds while the document is plain ASCII text, lists and objects. A
    change that breaks it needs a new policy hash function, and says so here.
    """
    document = json.loads(er.POLICY_FILE.read_text(encoding="utf-8"))

    assert er.canonical(document) == decision_table._canonical(decision_table.POLICY)
    assert er.digest(document) == decision_table.POLICY_SHA256


@pytest.mark.parametrize(
    "version, recorded",
    [
        ("0", "3b9d0bd25b09"),  # every scan decided under policy version 0
        ("1", "1e33a1d3aa1a"),  # the policy version 1 test captures
        ("2", "b51693ecbf4d"),  # every scan decided under policy version 2
    ],
)
def test_earlier_policy_documents_stay_beside_the_current_one_unchanged(version, recorded):
    """A record pins the policy it was decided under; replaying it needs that document."""
    earlier = er.POLICY_FILE.parent / f"policy-{version}.json"
    document = json.loads(earlier.read_text(encoding="utf-8"))

    assert document["version"] == version
    assert decision_table.policy_sha256(document)[:12] == recorded
    assert er.POLICY_FILE.name == f"policy-{decision_table.POLICY['version']}.json"


def test_a_changed_policy_document_has_another_hash():
    document = json.loads(er.POLICY_FILE.read_text(encoding="utf-8"))
    path, value = next((path, value) for path, value in _leaves(document) if isinstance(value, str))

    changed = _changed(document, path, value + "x")

    assert decision_table.policy_sha256(changed) != decision_table.POLICY_SHA256


# --- the pins ------------------------------------------------------------------------------


@pytest.fixture
def deployed(tmp_path):
    """A copy of the scanner's code and data files, as a build holds them."""
    copied = tmp_path / "extension_shield"
    shutil.copytree(PACKAGE, copied, ignore=shutil.ignore_patterns("__pycache__"))
    return copied


def _pins_of(build):
    return er.file_pins(
        policy_file=build / "scoring" / "policy" / er.POLICY_FILE.name,
        rulepacks_dir=build / "governance" / "rulepacks",
        config_dir=build / "config",
        bundled_rules=build / "config" / "custom_semgrep_rules.yaml",
        code_trees={
            "build": build,
            "scoring": build / "scoring",
            "governance": build / "governance",
        },
    )


def _one_byte_changed(path):
    data = bytearray(path.read_bytes())
    data[len(data) // 2] ^= 0x01
    path.write_bytes(bytes(data))


def test_the_copy_of_the_build_pins_as_the_build_does(deployed):
    assert _pins_of(deployed) == er.file_pins()


@pytest.mark.parametrize(
    "changed, named",
    [
        (
            f"scoring/policy/{er.POLICY_FILE.name}",
            {"policy.file_sha256", "code.scoring", "code.build"},
        ),
        (
            "governance/rulepacks/CWS_LIMITED_USE.yaml",
            {"rulepacks.CWS_LIMITED_USE.yaml", "code.governance", "code.build"},
        ),
        (
            "config/custom_semgrep_rules.yaml",
            {"bundled_rules_sha256", "config.custom_semgrep_rules.yaml", "code.build"},
        ),
        ("config/sensitive_domains.json", {"config.sensitive_domains.json", "code.build"}),
        ("scoring/gates.py", {"code.scoring", "code.build"}),
        ("scoring/decision_table.py", {"code.scoring", "code.build"}),
        ("governance/rules_engine.py", {"code.governance", "code.build"}),
        ("core/analyzers/sast.py", {"code.build"}),
        ("data/permission_notes.json", {"code.build"}),
    ],
)
def test_one_changed_byte_in_a_file_that_can_move_a_verdict_is_detected(deployed, changed, named):
    record = {"pins": _pins_of(deployed)}
    assert er.pin_differences(record, _pins_of(deployed)) == []

    _one_byte_changed(deployed / changed)

    differences = er.pin_differences(record, _pins_of(deployed))
    assert {line.split(":", 1)[0] for line in differences} == named


def test_a_file_added_removed_or_renamed_is_detected(deployed):
    before = _pins_of(deployed)

    (deployed / "governance" / "rulepacks" / "EXTRA.yaml").write_text("rules: []\n")
    added = _pins_of(deployed)
    (deployed / "governance" / "rulepacks" / "EXTRA.yaml").unlink()
    (deployed / "scoring" / "gates.py").rename(deployed / "scoring" / "gates_renamed.py")
    renamed = _pins_of(deployed)

    assert "rulepacks.EXTRA.yaml: recorded None" in " ".join(
        er.pin_differences({"pins": before}, added)
    )
    assert before["code"]["governance"] != added["code"]["governance"]
    assert before["code"]["scoring"] != renamed["code"]["scoring"]
    assert before["rulepacks"] == renamed["rulepacks"]


def test_the_hash_of_a_code_tree_is_the_one_the_format_describes(tmp_path):
    """Worked out here from the description alone, so another program can do the same."""
    files = {
        "a/b.py": b"one\n",
        "a-b.py": b"two\n",
        "a.json": b"{}\n",
        "B.yaml": b"x: 1\n",
        "deep/er/rules.yml": b"y: 2\n",
    }
    for name, data in files.items():
        (tmp_path / name).parent.mkdir(parents=True, exist_ok=True)
        (tmp_path / name).write_bytes(data)
    # Not counted: another kind of file, and a compiled cache.
    (tmp_path / "notes.txt").write_bytes(b"not a pinned kind\n")
    (tmp_path / "a" / "__pycache__").mkdir()
    (tmp_path / "a" / "__pycache__" / "b.json").write_bytes(b"{}\n")

    order = ["B.yaml", "a-b.py", "a.json", "a/b.py", "deep/er/rules.yml"]
    assert order == sorted(files)
    text = "".join(f"{name}\0{hashlib.sha256(files[name]).hexdigest()}\n" for name in order)

    assert er.tree_sha256(tmp_path) == hashlib.sha256(text.encode("utf-8")).hexdigest()


def test_every_kind_of_file_in_the_build_is_one_the_pins_hash():
    """A new kind of file in the package needs its suffix added to the pinned kinds."""
    kinds = {
        path.suffix
        for path in PACKAGE.rglob("*")
        if path.is_file() and "__pycache__" not in path.parts and not path.name.startswith(".")
    }

    assert kinds <= set(er._CODE_SUFFIXES)


def test_the_pins_name_the_policy_the_versions_and_every_data_file():
    pins = er.pins("1.2.3")

    assert pins["policy"] == {
        "version": decision_table.POLICY_VERSION,
        "sha256": decision_table.POLICY_SHA256,
        "file_sha256": er.file_sha256(er.POLICY_FILE),
    }
    assert set(pins["rulepacks"]) == {p.name for p in er.RULEPACKS_DIR.glob("*.yaml")}
    assert len(pins["rulepacks"]) >= 3
    assert pins["bundled_rules_sha256"] == pins["config"]["custom_semgrep_rules.yaml"]
    assert set(pins["code"]) == {"build", "scoring", "governance"}
    assert pins["versions"]["semgrep"] == "1.2.3"
    assert er.pins()["versions"]["semgrep"] == er.NOT_RECORDED
    assert all(
        isinstance(pins["versions"][name], (str, int))
        for name in ("decision", "scoring", "inventory", "inventory_required")
    )


@pytest.mark.parametrize(
    "answered, remembered",
    [
        ("1.2.3\n", "1.2.3"),
        ("a notice printed first\n1.2.3\n\n", "1.2.3"),
        ("", None),
        ("9" * 80 + "\n", "9" * 64),
    ],
)
def test_the_semgrep_version_is_the_last_line_the_installed_program_answers(
    monkeypatch, answered, remembered
):
    monkeypatch.setattr(sast, "_semgrep_version", "an earlier answer")
    monkeypatch.setattr(
        sast.JavaScriptAnalyzer, "_resolve_semgrep_executable", staticmethod(lambda: "semgrep")
    )
    monkeypatch.setattr(
        sast.subprocess, "run", lambda *_, **__: SimpleNamespace(stdout=answered, returncode=0)
    )

    assert sast.JavaScriptAnalyzer._is_semgrep_installed() is True
    assert sast.semgrep_version_seen() == remembered
    assert er.pins(sast.semgrep_version_seen())["versions"]["semgrep"] == (
        remembered or er.NOT_RECORDED
    )


def test_a_semgrep_version_the_caller_does_not_know_is_not_compared():
    record = {"pins": er.pins("1.2.3")}

    assert er.pin_differences(record) == []
    assert er.pin_differences(record, er.pins("1.2.4")) == [
        "versions.semgrep: recorded '1.2.3', now '1.2.4'"
    ]


# --- a record is whole, and any change to it is detected --------------------------------


@pytest.mark.parametrize("state", [REVIEW_STATE, BLOCK_STATE], ids=["review", "block"])
def test_the_record_of_a_scan_is_whole(state):
    record = _sealed(state, intake=INTAKE)

    assert er.problems(record) == []
    assert er.read(record) is record
    assert er.read({"extension_id": "any", "evidence_record": record}) is record
    assert record["record_kind"] == er.RECORD_KIND and record["record_version"] == "1.1"
    assert record["scan"] == {
        "scan_id": state["workflow_id"],
        "extension_id": state["workflow_id"],
        "as_of": ENDED,
        "coordinator": "langgraph",
    }
    assert record["runs"] == RUNS
    # It claims the two checks it holds everything for, and says what the third needs.
    assert record["checks"] == {
        "verdict_replay": "supported",
        "independent_derivation": "supported",
        "analyzer_rerun": "needs the package bytes, which are not kept with the record",
    }
    assert record["hashes"]["algorithm"] == "sha256"
    assert record["hashes"]["canonical_form"] == "RFC 8785"


@pytest.mark.parametrize("state", [REVIEW_STATE, BLOCK_STATE], ids=["review", "block"])
def test_the_record_states_the_decision_the_scan_stored(state):
    update = governance_node(copy.deepcopy(state)).update
    stored = json.loads(json.dumps(update["governance_bundle"], default=str))["decision"]
    decision = er.sealed(update["evidence_record"], coordinator=er.LANGGRAPH, runs=RUNS)["decision"]

    assert decision["verdict"] == update["governance_verdict"] == stored["final_verdict"]
    assert decision["authority"] == stored["final_authority"]
    assert decision["deciding_row"] == stored["deciding_row"]
    assert decision["policy_version"] == stored["policy_version"]
    assert decision["decision_version"] == stored["decision_version"]
    assert decision["insufficient_data"] == stored["insufficient_data"]
    assert decision["assessments"] == stored["assessments"]
    assert decision["reasons"] == stored["final_reasons"]


def test_every_value_in_a_record_is_covered_by_its_hash():
    """Replace each value in turn: the record no longer verifies and is refused."""
    record = _sealed(BLOCK_STATE, intake=INTAKE)
    leaves = list(_leaves(record))
    assert len(leaves) > 300

    for path, value in leaves:
        changed = _changed(record, path, _another(value))
        assert er.problems(changed), path
        with pytest.raises(er.RecordRefused):
            er.read(changed)


PARTS = (
    "scan",
    "subject",
    "runs",
    "inputs",
    "observations",
    "findings",
    "decision",
    "pins",
    "checks",
    "hashes",
)


@pytest.mark.parametrize("part", PARTS)
def test_a_record_without_one_of_its_parts_is_refused(part):
    record = _sealed(REVIEW_STATE, intake=INTAKE)
    assert set(record) == {"record_kind", "record_version", *PARTS}
    del record[part]

    assert er.problems(record) == [f"missing {part}"]
    with pytest.raises(er.RecordRefused, match=f"missing {part}"):
        er.read(record)
    with pytest.raises(er.RecordRefused, match=f"missing {part}"):
        er.replay(record)


def test_a_changed_record_says_which_hash_no_longer_matches():
    record = _sealed(REVIEW_STATE, intake=INTAKE)
    content = "the content hash does not match the record"
    whole = "the record hash does not match the record"

    # The scan's id is outside the content hash. The verdict is inside both.
    assert er.problems(_changed(record, ("scan", "scan_id"), "another-scan")) == [whole]
    assert er.problems(_changed(record, ("decision", "verdict"), "ALLOW")) == [content, whole]
    assert er.problems(_changed(record, ("hashes", "content"), "00" * 32)) == [content]
    assert er.problems(_changed(record, ("hashes", "record"), "00" * 32)) == [whole]


def test_a_damaged_record_is_refused_and_not_read_as_an_older_scan():
    """A scan that holds a record is read by its record, whatever else it holds."""
    stored = _stored_before(REVIEW_STATE)
    record = _sealed(REVIEW_STATE, intake=INTAKE)
    damaged = _changed(record, ("decision", "verdict"), "ALLOW")

    assert er.read({**stored, "evidence_record": record}) is record
    with pytest.raises(er.RecordRefused, match="hash does not match"):
        er.read({**stored, "evidence_record": damaged})
    with pytest.raises(er.RecordRefused, match="unknown record version"):
        er.read({**stored, "evidence_record": er.seal({**record, "record_version": "2.0"})})
    # A scan stored with no record reads as version 0.
    assert er.read({**stored, "evidence_record": None})["record_version"] == "0"


def test_a_record_holds_only_plain_json_values():
    """Text, whole numbers, true, false and null, in lists and objects with text keys."""
    draft = governance_node(copy.deepcopy(BLOCK_STATE)).update["evidence_record"]
    record = er.sealed(draft, coordinator=er.LANGGRAPH, intake=INTAKE, runs=RUNS)

    def plain(value):
        if type(value) is dict:
            return all(type(key) is str and plain(child) for key, child in value.items())
        if type(value) is list:
            return all(plain(child) for child in value)
        return value is None or type(value) in (str, int, bool)

    assert plain(draft) and plain(record)
    assert json.loads(json.dumps(record)) == record
    assert json.loads(er.canonical(record)) == record


def test_the_decision_part_is_plain_whatever_kinds_of_value_it_is_given():
    """A value with no canonical form is found when the part is written, not when it is read."""

    class Severity(str, enum.Enum):
        ERROR = "ERROR"

    given = {
        "extension_id": "",
        "gate_results": [],
        "rule_results": [],
        "sast_findings": [
            SimpleNamespace(
                check_id="a.rule", file_path="a.js", line_number=3.0, severity=Severity.ERROR
            )
        ],
        "subject_id": None,
        "coverage_gaps": ("first gap", "second gap"),
        "analyzed": True,
    }
    result = decision_table.evaluate(**given)

    draft = er.decided(
        scan_id="scan-1", given=given, result=result, coverage_basis={"files": (1, 2)}
    )

    match = draft["inputs"]["code_matches"][0]
    assert type(match["severity"]) is str and type(match["line_number"]) is int
    assert draft["inputs"]["coverage"] == {
        "gaps": ["first gap", "second gap"],
        "analyzed": True,
        "basis": {"files": [1, 2]},
    }
    with pytest.raises(ValueError):
        er.decided(scan_id="s", given=given, result=result, coverage_basis={"ratio": 0.5})


def test_a_table_input_the_record_has_no_place_for_is_refused():
    """A record never leaves out something the decision table was given."""
    given = {
        "extension_id": "",
        "gate_results": [],
        "rule_results": [],
        "sast_findings": [],
        "subject_id": None,
        "coverage_gaps": [],
        "analyzed": True,
    }
    result = decision_table.evaluate(**given)

    assert er.decided(scan_id="s", given=given, result=result)["record_kind"] == er.RECORD_KIND
    with pytest.raises(ValueError, match="no place for the table input policy"):
        er.decided(scan_id="s", given={**given, "policy": decision_table.POLICY}, result=result)
    with pytest.raises(ValueError, match="no place for the table input new_input"):
        er.decided(scan_id="s", given={**given, "new_input": 1}, result=result)
    # Every argument the table takes is either recorded or refused.
    parameters = set(inspect.signature(decision_table.evaluate).parameters)
    assert parameters - set(er.TABLE_INPUTS) == {"policy"}
    assert set(er.TABLE_INPUTS) <= parameters


def test_the_record_is_given_the_very_arguments_and_result_of_the_deciding_call(monkeypatch):
    seen = {}
    evaluate, decided = decision_table.evaluate, er.decided

    def recording_evaluate(**kwargs):
        seen["called_with"] = kwargs
        seen["returned"] = evaluate(**kwargs)
        return seen["returned"]

    def recording_decided(**kwargs):
        seen["record"] = kwargs
        return decided(**kwargs)

    monkeypatch.setattr(governance_nodes.decision_table, "evaluate", recording_evaluate)
    monkeypatch.setattr(governance_nodes.evidence_record, "decided", recording_decided)

    update = governance_node(copy.deepcopy(BLOCK_STATE)).update

    assert update["evidence_record"]["decision"]["verdict"] == update["governance_verdict"]
    assert seen["record"]["given"] == seen["called_with"]
    assert all(
        seen["record"]["given"][name] is seen["called_with"][name] for name in seen["called_with"]
    )
    assert seen["record"]["result"] is seen["returned"]


def test_a_value_added_to_or_taken_from_a_record_is_detected():
    record = _sealed(REVIEW_STATE, intake=INTAKE)

    for build in (
        lambda r: r.update(note="added"),
        lambda r: r["decision"].update(note="added"),
        lambda r: r["inputs"]["gates"].pop(),
        lambda r: r["inputs"]["gates"].reverse(),
        lambda r: r["decision"].pop("deciding_row"),
        lambda r: r["runs"].append(r["runs"][0]),
        lambda r: r["hashes"].update(note="added"),
        lambda r: r["hashes"].update(algorithm="sha512"),
        lambda r: r.pop("checks"),
    ):
        changed = copy.deepcopy(record)
        build(changed)
        assert er.problems(changed)


def test_the_content_hash_sets_aside_only_what_differs_between_two_scans():
    """The scan's id and time and how long each run took; every other value is covered."""
    record = _sealed(BLOCK_STATE, intake=INTAKE)

    covered, set_aside = 0, 0
    for path, value in _leaves(record):
        if path[0] == "hashes":
            continue
        resealed = er.seal(_changed(record, path, _another(value)))
        assert resealed["hashes"]["record"] != record["hashes"]["record"], path
        if any(part in SET_ASIDE for part in path):
            assert resealed["hashes"]["content"] == record["hashes"]["content"], path
            set_aside += 1
        else:
            assert resealed["hashes"]["content"] != record["hashes"]["content"], path
            covered += 1

    # scan_id, extension_id, as_of and coordinator, then a duration and a late mark for each run.
    assert set_aside == 4 + 2 * len(RUNS)
    assert covered > 300


def test_the_two_hashes_are_the_ones_the_format_describes():
    """Worked out here from the description alone, so another program can do the same."""
    record = _sealed(BLOCK_STATE, intake=INTAKE)

    def sha256_of_the_canonical_form(value):
        return hashlib.sha256(er.canonical(value)).hexdigest()

    # The content: the record without its scan block and its hashes, and without
    # each run's duration and late mark.
    content = {key: value for key, value in record.items() if key not in ("scan", "hashes")}
    content["runs"] = [
        {key: value for key, value in run.items() if key not in ("duration_ms", "late")}
        for run in record["runs"]
    ]
    content_hash = sha256_of_the_canonical_form(content)
    # The record: everything, with the hashes block holding the content hash alone.
    whole = {key: value for key, value in record.items() if key != "hashes"}
    record_hash = sha256_of_the_canonical_form({**whole, "hashes": {"content": content_hash}})

    assert record["hashes"] == {
        "algorithm": "sha256",
        "canonical_form": "RFC 8785",
        "content": content_hash,
        "record": record_hash,
    }


def test_the_decision_part_is_the_same_whatever_order_the_evidence_arrived_in(monkeypatch):
    """Analyzers finish in any order. Lists whose order means nothing are written sorted."""
    seen = {}
    decided = er.decided
    monkeypatch.setattr(
        governance_nodes.evidence_record,
        "decided",
        lambda **kwargs: seen.update(kwargs) or decided(**kwargs),
    )
    governance_node(copy.deepcopy(BLOCK_STATE))
    given, (decision, findings, observations) = seen["given"], seen["result"]
    assert min(len(given["gate_results"]), len(given["rule_results"]), len(findings)) >= 2
    assert len(observations) >= 2
    # The same rule in two files, and twice in one of them.
    matches = [
        SimpleNamespace(check_id="a.rule", file_path="b.js", line_number=7, severity="ERROR"),
        SimpleNamespace(check_id="a.rule", file_path="b.js", line_number=3, severity="ERROR"),
        SimpleNamespace(check_id="a.rule", file_path="a.js", line_number=9, severity="WARNING"),
        SimpleNamespace(check_id="b.rule", file_path="a.js", line_number=None, severity="ERROR"),
    ]

    def gates(order):
        rows = [
            SimpleNamespace(
                gate_id=gate.gate_id,
                decision=gate.decision,
                triggered=gate.triggered,
                reasons=gate.reasons,
                conditions={"seen_in": order(["b.js", "a.js", "c.js"])},
            )
            for gate in given["gate_results"]
        ]
        return order(rows)

    def written(order):
        return er.canonical(
            er.decided(
                scan_id="scan-1",
                given={
                    **given,
                    "gate_results": gates(order),
                    "rule_results": order(list(given["rule_results"])),
                    "sast_findings": order(matches),
                },
                result=(decision, order(list(findings)), dict(order(list(observations.items())))),
            )
        )

    assert written(list) == written(lambda rows: list(reversed(rows)))
    # The gaps are the one list that keeps its order: a coverage review lists them as given.
    gaps = {**given, "coverage_gaps": ["first", "second"]}
    swapped = {**given, "coverage_gaps": ["second", "first"]}
    result = (decision, findings, observations)
    assert er.decided(scan_id="s", given=gaps, result=result)["inputs"]["coverage"]["gaps"] == [
        "first",
        "second",
    ]
    assert er.canonical(er.decided(scan_id="s", given=gaps, result=result)) != er.canonical(
        er.decided(scan_id="s", given=swapped, result=result)
    )


@pytest.mark.parametrize("state", [REVIEW_STATE, BLOCK_STATE], ids=["review", "block"])
def test_the_table_decides_the_same_whatever_order_its_inputs_are_in(state, monkeypatch):
    """The record lists the inputs sorted. A replay must not depend on the order a scan had."""
    seen = {}
    decided = er.decided
    monkeypatch.setattr(
        governance_nodes.evidence_record,
        "decided",
        lambda **kwargs: seen.update(kwargs) or decided(**kwargs),
    )
    governance_node(copy.deepcopy(state))
    given = seen["given"]
    assert len(given["gate_results"]) >= 2 and len(given["rule_results"]) >= 2

    def decided_from(order):
        gates = [
            SimpleNamespace(
                gate_id=gate.gate_id,
                decision=gate.decision,
                triggered=gate.triggered,
                reasons=gate.reasons,
                conditions=dict(order(list((gate.conditions or {}).items()))),
            )
            for gate in given["gate_results"]
        ]
        decision, findings, observations = decision_table.evaluate(
            **{
                **given,
                "gate_results": order(gates),
                "rule_results": order(list(given["rule_results"])),
                "sast_findings": order(list(given["sast_findings"])),
            }
        )
        return (
            er._decision(decision, None),
            er._findings(findings, decision_table.POLICY),
            er._observations(observations),
        )

    assert decided_from(list) == decided_from(lambda rows: list(reversed(rows)))
    # Why it holds: an observation is named without its method, and each kind of
    # item is observed by one method only.
    methods = {}
    for _, method, kind in decision_table.POLICY["sources"].values():
        methods.setdefault(kind, set()).add(method)
    assert all(len(found) == 1 for found in methods.values())


@pytest.mark.parametrize("state", [REVIEW_STATE, BLOCK_STATE], ids=["review", "block"])
def test_the_coverage_basis_is_what_the_scan_stored_about_its_code(state):
    """The values the coverage gaps were worked out from, as the signal pack holds them."""
    update = governance_node(copy.deepcopy(state)).update
    stored = json.loads(json.dumps(update["governance_bundle"], default=str))
    sast, scoring = stored["signal_pack"]["sast"], stored["scoring_v2"]
    coverage = update["evidence_record"]["inputs"]["coverage"]

    assert coverage["basis"] == {
        "files_scanned": sast["files_scanned"],
        "code_files": sast["code_files"],
        "unanalyzed_files": sast["unanalyzed_files"],
        "coverage_state": sast["coverage_state"],
        "coverage_version": sast["coverage_version"],
        "scan_error": bool(sast["scan_error"]),
        "code_matches": len(sast["deduped_findings"]),
        "network_analysis": bool(stored["signal_pack"]["network"]["enabled"]),
    }
    assert coverage["gaps"] == scoring["coverage_review_reasons"]
    assert coverage["analyzed"] is (not scoring["insufficient_data"])


def test_each_value_of_the_coverage_basis_comes_from_its_own_place():
    given = {
        "extension_id": "",
        "gate_results": [],
        "rule_results": [],
        "sast_findings": [],
        "subject_id": None,
        "coverage_gaps": [],
        "analyzed": True,
    }
    pack = SimpleNamespace(
        sast=SimpleNamespace(
            files_scanned=3,
            code_files=5,
            unanalyzed_files=2,
            coverage_state="partial",
            coverage_version=6,
            scan_error="the code scan did not finish",
            deduped_findings=[object(), object(), object(), object()],
        ),
        network=SimpleNamespace(enabled=True),
    )

    draft = governance_nodes._decision_part_of_the_record(
        "scan-1", given, decision_table.evaluate(**given), pack
    )

    assert draft["inputs"]["coverage"]["basis"] == {
        "files_scanned": 3,
        "code_files": 5,
        "unanalyzed_files": 2,
        "coverage_state": "partial",
        "coverage_version": 6,
        "scan_error": True,
        "code_matches": 4,
        "network_analysis": True,
    }


def test_sealing_reads_the_clock_only_for_the_time_the_scan_ended():
    draft = governance_node(copy.deepcopy(REVIEW_STATE)).update["evidence_record"]
    again = governance_node(copy.deepcopy(REVIEW_STATE)).update["evidence_record"]

    assert er.canonical(draft) == er.canonical(again)
    assert "as_of" not in draft["scan"] and "hashes" not in draft
    first = er.sealed(draft, coordinator=er.LANGGRAPH, runs=RUNS)
    second = er.sealed(draft, coordinator=er.LANGGRAPH, runs=RUNS, as_of=ENDED)
    assert first["scan"]["as_of"][:2] == "20" and second["scan"]["as_of"] == ENDED
    assert first["hashes"]["content"] == second["hashes"]["content"]
    assert "as_of" not in draft["scan"]  # sealing changes nothing it was given


def test_a_scan_that_made_no_decision_has_no_record():
    for draft in (None, {}, {"record_kind": "something else"}):
        assert er.sealed(draft, coordinator=er.LANGGRAPH, intake=INTAKE, runs=RUNS) is None


def test_the_subject_is_the_bytes_as_received_and_what_was_read_from_them():
    identity = {
        "artifact_id": INTAKE["subject_id"],
        "file_sha256": INTAKE["sha256"],
        "size_bytes": INTAKE["size_bytes"],
        "container": "crx3",
        "signature": "verified",
        "key_id": "k" * 32,
        "payload_sha256": "9a" * 32,
    }

    subject = _sealed(REVIEW_STATE, intake=INTAKE, identity=identity)["subject"]
    without_intake = _sealed(REVIEW_STATE, identity=identity)["subject"]
    bare = _sealed(REVIEW_STATE)["subject"]

    assert subject == {
        "id": INTAKE["subject_id"],
        "sha256": INTAKE["sha256"],
        "size_bytes": 4096,
        "acquisition": {"source": "upload", "host": None, "hashed": "on_arrival"},
        "container": {
            "type": "crx3",
            "signature": "verified",
            "key_id": "k" * 32,
            "payload_sha256": "9a" * 32,
        },
    }
    assert without_intake == {**subject, "acquisition": er.NOT_RECORDED}
    assert set(bare.values()) == {er.NOT_RECORDED}
    # The bytes as received name the subject, whatever was read from a file later.
    other = {**identity, "artifact_id": "sha256:" + "77" * 32, "file_sha256": "77" * 32}
    named = _sealed(REVIEW_STATE, intake=INTAKE, identity={**other, "size_bytes": 1})["subject"]
    assert (named["id"], named["sha256"], named["size_bytes"]) == (
        INTAKE["subject_id"],
        INTAKE["sha256"],
        INTAKE["size_bytes"],
    )


def test_a_record_whose_decision_is_about_other_bytes_is_refused():
    record = _sealed(REVIEW_STATE, intake=INTAKE)
    other = copy.deepcopy(record)
    other["inputs"]["subject_id"] = "sha256:" + "00" * 32

    assert er.problems(er.seal(other)) == ["the decision is about other bytes than the subject"]
    with pytest.raises(er.RecordRefused, match="other bytes"):
        er.read(er.seal(other))


# --- versions ----------------------------------------------------------------------------


def test_a_record_of_an_unknown_major_version_is_refused():
    record = _sealed(REVIEW_STATE)

    for version in ("2.0", "3", "0.9", "", None, 1):
        with pytest.raises(er.RecordRefused, match="unknown record version"):
            er.read(er.seal({**record, "record_version": version}))


def test_a_later_minor_version_is_read_and_its_new_fields_are_covered():
    record = er.seal({**_sealed(REVIEW_STATE), "record_version": "1.4", "added_later": {"a": 1}})

    assert er.read(record) is record
    assert er.problems(_changed(record, ("added_later", "a"), 2))


def test_something_that_is_not_a_record_or_a_stored_scan_is_refused():
    for payload in (
        None,
        [],
        "text",
        {},
        {"status": "failed", "error": "the archive could not be opened"},
        {"evidence_record": "not a record", "governance_bundle": {}},
        {"evidence_record": {"record_kind": "other"}, "governance_bundle": {}},
        {"record_kind": "other", "record_version": "1.0"},
    ):
        with pytest.raises(er.RecordRefused):
            er.read(payload)


# --- a scan stored before the record existed ---------------------------------------------


def _stored_before(state, **more):
    """A scan as it was stored before the record existed, read back from JSON."""
    update = governance_node(copy.deepcopy(state)).update
    return json.loads(
        json.dumps(
            {
                "bundle_format": eb.BUNDLE_FORMAT,
                "extension_id": state["workflow_id"],
                "governance_bundle": update["governance_bundle"],
                **more,
            },
            default=str,
        )
    )


def _shape(value):
    """The keys of a document, at every depth, without its values."""
    if isinstance(value, dict):
        return {key: _shape(child) for key, child in value.items()}
    return None


@pytest.mark.parametrize("state", [REVIEW_STATE, BLOCK_STATE], ids=["review", "block"])
def test_an_older_stored_scan_reads_in_the_same_shape_as_version_0(state):
    stored = _stored_before(state)
    kept = copy.deepcopy(stored)

    old = er.read(stored)
    new = _sealed(state)

    assert old["record_kind"] == er.RECORD_KIND and old["record_version"] == "0"
    assert set(old) == set(new)
    for part in ("subject", "decision", "checks"):
        assert _shape(old[part]) == _shape(new[part]), part
    # From version 1.1 the scan part names the path that wrote the record; older
    # scans, like version 1.0 records, do not.
    assert _shape(old["scan"]) == _shape(
        {key: value for key, value in new["scan"].items() if key != "coordinator"}
    )
    assert set(old["pins"]) == set(new["pins"])
    for part in ("policy", "versions"):
        assert set(old["pins"][part]) == set(new["pins"][part]), part
    assert set(old["inputs"]) == set(new["inputs"])
    assert set(old["inputs"]["coverage"]) == set(new["inputs"]["coverage"])
    assert [set(gate) for gate in old["inputs"]["gates"]] == [
        set(gate) for gate in new["inputs"]["gates"]
    ]
    assert [set(row) for row in old["findings"]] == [set(row) for row in new["findings"]]
    # Never rewritten: reading changes nothing, and shares nothing with what it read.
    assert stored == kept
    old["decision"]["assessments"].clear()
    old["inputs"]["coverage"]["gaps"].clear()
    assert stored == kept


def test_version_0_says_what_the_old_format_holds_and_not_recorded_for_the_rest():
    stored = _stored_before(BLOCK_STATE)
    bundle = stored["governance_bundle"]

    old = er.read(stored)
    new = _sealed(BLOCK_STATE)

    # What the old format holds reads as the new record states it.
    assert old["decision"] == new["decision"]
    assert old["inputs"]["rules"] == new["inputs"]["rules"]
    assert old["inputs"]["code_matches"] == new["inputs"]["code_matches"]
    assert old["inputs"]["coverage"]["gaps"] == new["inputs"]["coverage"]["gaps"]
    assert old["inputs"]["coverage"]["analyzed"] is True
    assert old["scan"]["extension_id"] == BLOCK_STATE["workflow_id"]
    assert [(g["gate_id"], g["triggered"], g["reasons"]) for g in old["inputs"]["gates"]] == [
        (g["gate_id"], g["triggered"], g["reasons"]) for g in new["inputs"]["gates"]
    ]
    assert [(f["id"], f["claim"], f["basis"], f["level"], f["grant"]) for f in old["findings"]] == [
        (f["id"], f["claim"], f["basis"], f["level"], f["grant"]) for f in new["findings"]
    ]
    assert old["pins"]["policy"]["version"] == bundle["decision"]["policy_version"]
    assert old["pins"]["versions"]["decision"] == bundle["decision"]["decision_version"]
    assert old["pins"]["versions"]["scoring"] == bundle["scoring_v2"]["scoring_version"]

    # What it does not hold.
    missing = er.NOT_RECORDED
    assert {gate["conditions"] for gate in old["inputs"]["gates"]} == {missing}
    assert old["observations"] == missing and old["hashes"] == missing
    assert old["runs"] == missing and old["scan"]["as_of"] == missing
    assert old["inputs"]["org_policy"] == missing
    assert old["inputs"]["coverage"]["basis"] == missing
    assert {f["impact"] for f in old["findings"]} == {missing}
    assert set(old["subject"].values()) == {missing}
    assert old["pins"]["policy"]["sha256"] == missing
    assert old["pins"]["policy"]["file_sha256"] == missing
    assert all(
        old["pins"][name] == missing
        for name in ("rulepacks", "bundled_rules_sha256", "config", "code")
    )
    assert old["pins"]["versions"]["semgrep"] == missing
    assert old["checks"] == er.CHECKS_V0
    assert old["checks"]["independent_derivation"].startswith("not supported")


def test_version_0_lists_findings_only_when_the_table_made_the_verdict():
    """Earlier scans stored the table's findings beside a verdict another engine made."""
    stored = _stored_before(BLOCK_STATE)
    table = stored["governance_bundle"]["decision_table"]
    assert table["authoritative"] is True and er.read(stored)["findings"]

    for earlier in ({**table, "authoritative": False}, {"findings": table["findings"]}, None):
        bundle = {**stored["governance_bundle"], "decision_table": earlier}
        old = er.read({**stored, "governance_bundle": bundle})
        assert old["findings"] == er.NOT_RECORDED
        assert old["decision"]["verdict"] == "BLOCK"
        assert isinstance(old["inputs"]["gates"], list) and isinstance(old["inputs"]["rules"], list)


def test_version_0_shows_the_run_and_intake_records_a_later_scan_stored():
    identity = {"artifact_id": INTAKE["subject_id"], "file_sha256": INTAKE["sha256"]}

    for name in ("artifact", "artifact_identity"):
        old = er.read(
            _stored_before(REVIEW_STATE, analyzer_runs=RUNS, intake=INTAKE, **{name: identity})
        )
        assert old["runs"] == RUNS
        assert old["subject"]["id"] == INTAKE["subject_id"]
        assert old["subject"]["acquisition"]["hashed"] == "on_arrival"


def test_a_stored_scan_with_a_bare_bundle_still_reads():
    old = er.read({"governance_bundle": {}})

    assert old["record_version"] == "0"
    assert old["decision"]["verdict"] == er.NOT_RECORDED
    assert old["inputs"]["gates"] == er.NOT_RECORDED and old["findings"] == er.NOT_RECORDED
    assert er.canonical(old)  # the presentation is itself plain JSON


# --- deciding again from the record alone ------------------------------------------------


@pytest.mark.parametrize("state", [REVIEW_STATE, BLOCK_STATE], ids=["review", "block"])
def test_a_replay_from_the_record_alone_agrees_and_makes_no_network_call(state):
    # As a record is stored: JSON text, read back.
    record = json.loads(json.dumps(_sealed(state, intake=INTAKE)))
    policy_file = json.loads(er.POLICY_FILE.read_text(encoding="utf-8"))

    with outside_network_refused() as attempts:
        decision, findings, observations = er.replay(record)
        differences = er.replay_differences(record)
        with_the_data_file = er.replay_differences(record, policy_file)

    assert attempts == []
    assert differences == [] and with_the_data_file == []
    assert decision == record["decision"]
    assert findings == record["findings"] and observations == record["observations"]


def test_a_replay_reads_the_inputs_and_not_the_stated_decision():
    record = _sealed(BLOCK_STATE, intake=INTAKE)
    assert record["decision"]["verdict"] == "BLOCK"

    restated = copy.deepcopy(record)
    restated["decision"]["verdict"] = "ALLOW"
    no_gate_fired = copy.deepcopy(record)
    for gate in no_gate_fired["inputs"]["gates"]:
        gate["triggered"], gate["conditions"] = False, {}

    assert er.replay_differences(er.seal(restated)) == [
        "decision.verdict: recorded 'ALLOW', replayed 'BLOCK'"
    ]
    assert er.replay(er.seal(no_gate_fired))[0]["verdict"] != "BLOCK"
    assert "the findings differ" in er.replay_differences(er.seal(no_gate_fired))
    # What the record says the table derived is compared too, each part by itself.
    assert len(record["observations"]) >= 2 and len(record["findings"]) >= 2
    fewer_observations = er.seal({**record, "observations": record["observations"][:-1]})
    fewer_findings = er.seal({**record, "findings": record["findings"][:-1]})
    assert er.replay_differences(fewer_observations) == ["the observations differ"]
    assert er.replay_differences(fewer_findings) == ["the findings differ"]


def test_a_scan_that_analyzed_nothing_is_recorded_as_such_and_replays():
    given = {
        "extension_id": "",
        "gate_results": [],
        "rule_results": [],
        "sast_findings": [],
        "subject_id": None,
        "coverage_gaps": ["No code file could be read"],
        "analyzed": False,
    }
    result = decision_table.evaluate(**given)
    draft = er.decided(scan_id="scan-1", given=given, result=result)
    record = er.sealed(draft, coordinator=er.LANGGRAPH, runs=RUNS)

    assert record["inputs"]["coverage"] == {
        "gaps": ["No code file could be read"],
        "analyzed": False,
        "basis": er.NOT_RECORDED,
    }
    # With no code analyzed, no dimension is covered at all.
    assert {a["coverage"] for a in record["decision"]["assessments"]} == {"none"}
    assert er.problems(record) == [] and er.replay_differences(record) == []
    # A replay reads what the record holds: told the code was analyzed, it assesses otherwise.
    as_if_analyzed = er.seal(_changed(record, ("inputs", "coverage", "analyzed"), True))
    assert {a["coverage"] for a in er.replay(as_if_analyzed)[0]["assessments"]} == {"partial"}
    assert [line.split(":")[0] for line in er.replay_differences(as_if_analyzed)] == [
        "decision.assessments"
    ]


def test_a_replay_refuses_a_record_that_does_not_verify():
    record = _sealed(REVIEW_STATE, intake=INTAKE)
    changed = _changed(record, ("inputs", "coverage", "analyzed"), False)

    with pytest.raises(er.RecordRefused, match="hash does not match"):
        er.replay(changed)
    with pytest.raises(er.RecordRefused):
        er.replay(er.read(_stored_before(REVIEW_STATE)))  # version 0 holds too little
    with pytest.raises(er.RecordRefused, match="version-1 form"):
        er.replay(er.seal({**record, "inputs": {"gates": "not a list"}}))
    with pytest.raises(er.RecordRefused, match="version-1 form"):
        er.replay(er.seal({**record, "decision": "not a decision"}))
    with pytest.raises(er.RecordRefused, match="names no policy"):
        er.replay(er.seal({**record, "pins": {"versions": record["pins"]["versions"]}}))


@pytest.mark.parametrize("error", [AttributeError, KeyError, TypeError, ValueError])
def test_inputs_the_table_cannot_read_are_a_refusal(monkeypatch, error):
    """Whatever goes wrong while deciding from a record's inputs, the caller sees one kind."""
    record = _sealed(REVIEW_STATE, intake=INTAKE)

    def cannot_read(**_):
        raise error("an input in another form")

    monkeypatch.setattr(er.decision_table, "evaluate", cannot_read)

    with pytest.raises(er.RecordRefused, match="version-1 form"):
        er.replay(record)


def test_a_replay_refuses_a_policy_the_record_was_not_decided_under():
    record = _sealed(REVIEW_STATE)
    other = {**json.loads(er.POLICY_FILE.read_text(encoding="utf-8")), "version": "9"}

    with pytest.raises(er.RecordRefused, match="another policy document"):
        er.replay(record, other)
    pinned = _changed(record, ("pins", "policy", "sha256"), "00" * 32)
    with pytest.raises(er.RecordRefused, match="another policy document"):
        er.replay(er.seal(pinned))


def test_an_organisations_lists_are_recorded_with_the_id_they_were_looked_up_by():
    extension_id = "abcdefghijklmnopabcdefghijklmnop"
    lists = OrgPolicy(block_ids={extension_id, "z" * 32}, allow_ids={"y" * 32})
    given = {
        "extension_id": extension_id,
        "gate_results": [],
        "rule_results": [],
        "sast_findings": [],
        "subject_id": None,
        "coverage_gaps": [],
        "analyzed": True,
        "org_policy": lists,
    }
    result = decision_table.evaluate(**given)

    draft = er.decided(scan_id="scan-1", given=given, result=result)
    record = er.sealed(draft, coordinator=er.LANGGRAPH, runs=RUNS)

    assert result[0].verdict.value == "BLOCK"
    assert record["inputs"]["org_policy"] == {
        "extension_id": extension_id,
        "allow_ids": ["y" * 32],
        "block_ids": [extension_id, "z" * 32],
    }
    assert er.replay_differences(record) == []
    another = er.seal(_changed(record, ("inputs", "org_policy", "extension_id"), "x" * 32))
    assert another["hashes"]["content"] != record["hashes"]["content"]
    assert er.replay(another)[0]["verdict"] != "BLOCK"


# --- the writer changes nothing else, and can be turned off -------------------------------

CLOCK = {"created_at", "triggered_at", "timestamp", "extracted_at"}


def _stored_by_the_governance_step(state):
    def without_clock(value):
        if isinstance(value, dict):
            return {key: without_clock(child) for key, child in value.items() if key not in CLOCK}
        if isinstance(value, list):
            return [without_clock(child) for child in value]
        return value

    update = governance_node(copy.deepcopy(state)).update
    return without_clock(json.loads(json.dumps(update, default=str)))


@pytest.mark.parametrize("state", [REVIEW_STATE, BLOCK_STATE], ids=["review", "block"])
@pytest.mark.parametrize("switch", ["off", "OFF", "0", "false"])
def test_with_the_writer_off_a_scan_stores_everything_else_unchanged(state, switch, monkeypatch):
    written = _stored_by_the_governance_step(state)
    monkeypatch.setenv("EVIDENCE_RECORD", switch)

    not_written = _stored_by_the_governance_step(state)

    assert written["evidence_record"]["record_kind"] == er.RECORD_KIND
    assert not_written["evidence_record"] is None
    assert {**written, "evidence_record": None} == not_written
    ended = nodes.cleanup_node({"evidence_record": None}, coordinator=er.LANGGRAPH)
    assert ended.update["evidence_record"] is None


def test_the_record_is_not_part_of_what_the_decision_is_stored_with():
    update = governance_node(copy.deepcopy(BLOCK_STATE)).update

    for part in ("governance_bundle", "governance_report", "shadow_decisions"):
        assert er.RECORD_KIND not in json.dumps(update[part], default=str), part


def test_a_record_that_cannot_be_written_does_not_fail_the_scan(monkeypatch):
    def broken(**_kwargs):
        raise RuntimeError("the record could not be built")

    expected = _stored_by_the_governance_step(REVIEW_STATE)
    monkeypatch.setattr(governance_nodes.evidence_record, "decided", broken)

    without = _stored_by_the_governance_step(REVIEW_STATE)

    assert without["governance_verdict"] == "NEEDS_REVIEW"
    assert without == {**expected, "evidence_record": None}


def test_a_record_that_cannot_be_sealed_does_not_fail_the_scan(monkeypatch):
    draft = governance_node(copy.deepcopy(REVIEW_STATE)).update["evidence_record"]
    state = {"evidence_record": draft, "analyzer_runs": RUNS, "status": "running"}

    sealed = nodes.cleanup_node(state, coordinator=er.LANGGRAPH).update
    # A fraction has no canonical form, so this record cannot be hashed.
    unsealable = nodes.cleanup_node(
        {**state, "evidence_record": {**draft, "inputs": {"ratio": 0.5}}},
        coordinator=er.LANGGRAPH,
    ).update

    assert er.problems(sealed["evidence_record"]) == [] and sealed["status"] == "completed"
    assert sealed["evidence_record"]["runs"] == RUNS
    assert unsealable["evidence_record"] is None and unsealable["status"] == "completed"
    assert unsealable["analyzer_runs"] == RUNS


def test_a_failed_scan_seals_no_record():
    """A record states a decision the scan stands by. A failed scan stands by none."""
    draft = governance_node(copy.deepcopy(REVIEW_STATE)).update["evidence_record"]
    state = {"evidence_record": draft, "analyzer_runs": RUNS}

    completed = nodes.cleanup_node({**state, "status": "running"}, coordinator=er.LANGGRAPH).update
    failed = nodes.cleanup_node({**state, "status": nodes.FAILED}, coordinator=er.LANGGRAPH).update

    assert completed["status"] == "completed" and er.problems(completed["evidence_record"]) == []
    assert failed["status"] == nodes.FAILED and failed["evidence_record"] is None
    assert failed["analyzer_runs"] == RUNS


# --- two scans of the same package ---------------------------------------------------------


@pytest.fixture(scope="module")
def two_scans(tmp_path_factory):
    """The sample package scanned twice, start to end, with the outside network refused."""
    folder = tmp_path_factory.mktemp("two_scans")
    package = folder / "sample.zip"
    package.write_bytes(sample_package())
    finals = []
    with pytest.MonkeyPatch.context() as patch:
        patch.setenv("EXTENSION_STORAGE_PATH", str(folder / "storage"))
        patch.delenv("CHROMESTATS_API_KEY", raising=False)
        patch.delenv("EVIDENCE_RECORD", raising=False)
        for scan_id in ("first-scan", "second-scan"):
            with outside_network_refused() as attempts:
                final = build_graph().invoke(eb.initial_state(scan_id, str(package), "upload"))
            assert attempts == []
            assert final["status"] == "completed" and final["governance_verdict"]
            finals.append(final)
    return finals


def test_a_whole_scan_ends_with_a_record_of_what_it_decided_and_on_which_bytes(two_scans):
    final = two_scans[0]
    record = final["evidence_record"]
    stored = json.loads(json.dumps(final["governance_bundle"], default=str))

    assert er.problems(record) == [] and er.read(record) is record
    assert record["scan"]["scan_id"] == "first-scan"
    assert record["decision"]["verdict"] == final["governance_verdict"]
    assert record["decision"]["deciding_row"] == stored["decision"]["deciding_row"]
    assert record["decision"]["reasons"] == stored["decision"]["final_reasons"]
    assert record["runs"] == final["analyzer_runs"]
    # The decision, the subject and the bytes as received are about the same bytes.
    assert record["subject"]["id"] == final["intake"]["subject_id"]
    assert record["subject"]["id"] == record["inputs"]["subject_id"]
    assert record["subject"]["id"] == stored["facts"]["artifact_hash"]
    assert record["subject"]["sha256"] == final["intake"]["sha256"]
    assert record["subject"]["size_bytes"] == len(sample_package())
    assert record["subject"]["acquisition"] == {
        "source": "upload",
        "host": None,
        "hashed": final["intake"]["hashed"],
    }
    # A gate that fired is recorded with what it rested on.
    fired = [gate for gate in record["inputs"]["gates"] if gate["triggered"]]
    assert fired and all(gate["conditions"] for gate in fired)
    assert record["inputs"]["code_matches"] and record["observations"]
    assert er.pin_differences(record) == []
    assert record["pins"]["versions"]["semgrep"] != er.NOT_RECORDED


def test_scanning_the_same_package_twice_gives_the_same_record(two_scans):
    """Byte for byte, once the scan's id and time and each run's duration are set aside."""
    first, second = (final["evidence_record"] for final in two_scans)

    assert er.canonical(er.content_view(first)) == er.canonical(er.content_view(second))
    assert first["hashes"]["content"] == second["hashes"]["content"]
    assert first["hashes"]["record"] != second["hashes"]["record"]
    assert first["scan"]["scan_id"] != second["scan"]["scan_id"]
    differing = {
        path for (path, one), (_, other) in zip(_leaves(first), _leaves(second)) if one != other
    }
    assert {path[0] for path in differing} <= {"scan", "hashes", "runs"}
    assert all(path[-1] in SET_ASIDE for path in differing if path[0] == "runs")


def test_a_whole_scans_record_replays_with_no_network_call_after_storage(two_scans):
    record = json.loads(json.dumps(two_scans[1]["evidence_record"]))

    with outside_network_refused() as attempts:
        assert er.read(record) is record
        assert er.replay_differences(record) == []

    assert attempts == []


def test_a_capture_holds_the_record_of_its_scan(tmp_path, monkeypatch):
    package = tmp_path / "sample.zip"
    package.write_bytes(sample_package())
    monkeypatch.setenv("EXTENSION_STORAGE_PATH", str(tmp_path / "storage"))
    monkeypatch.delenv("CHROMESTATS_API_KEY", raising=False)
    monkeypatch.delenv("EVIDENCE_RECORD", raising=False)

    bundle = eb.capture_package(build_graph(), package, None)

    record = bundle["evidence_record"]
    assert bundle["bundle_format"] == 1 and bundle["network_attempts"] == []
    assert er.problems(record) == [] and er.read(bundle) is record
    assert record["subject"]["sha256"] == bundle["package"]["sha256"]
    assert record["decision"]["verdict"] == bundle["governance_bundle"]["decision"]["final_verdict"]
    assert record["runs"] == bundle["analyzer_runs"]


# --- nothing that decides reads the record -------------------------------------------------

# Where the record is made, sealed, carried and stored, and where it is left out
# of a served report. Nothing else names it.
HANDLES_THE_RECORD = {
    "api/main.py",
    "api/retired_score_fields.py",
    "governance/evidence_record.py",
    # Compare mode seals the typed run's record and compares the two records.
    "pipeline/compare.py",
    "workflow/governance_nodes.py",
    "workflow/nodes.py",
    "workflow/state.py",
}


def test_only_the_code_that_writes_and_stores_the_record_names_it():
    """No module under scoring/, no other module under governance/, and no report builder."""
    names_it = {
        path.relative_to(PACKAGE).as_posix()
        for path in PACKAGE.rglob("*.py")
        if "evidence_record" in path.read_text(encoding="utf-8")
    }

    assert names_it == HANDLES_THE_RECORD


def test_the_governance_step_calls_the_record_only_after_the_decision():
    source = (PACKAGE / "workflow" / "governance_nodes.py").read_text(encoding="utf-8")
    step = source[source.index("def governance_node(") : source.index("def _decision_part_of")]

    decided_at = step.index("decision_table.evaluate(")
    assert step.count("_decision_part_of_the_record(") == 1
    assert step.index("_decision_part_of_the_record(") > decided_at
    assert "evidence_record." not in step
