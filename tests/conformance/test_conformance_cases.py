"""The conformance cases hold for today's scanner.

The independent verifier (tools/verifier/) checks the same files from the other
side, in another language. Here: each stored case is the one
tests/conformance/build_cases.py builds from today's decision table; the
scanner's own replay agrees with every case the verifier must agree with and
differs on every case it must not; each refused case is defective in the way it
says; and the grades are the scanner's grades.
"""

import hashlib
import json
import re

import pytest

from extension_shield.governance import evidence_record as er
from extension_shield.scoring import decision_table
from tests.conformance import build_cases as bc

LOADED = {
    p.stem: json.loads(p.read_text(encoding="utf-8")) for p in sorted(bc.CASES.glob("*.json"))
}
RECORDS = {n: c for n, c in LOADED.items() if "kind" not in c}
GRADES = {n: c for n, c in LOADED.items() if c.get("kind") == "grades"}
ADDITIONS = next(c for c in LOADED.values() if c.get("kind") == "additions")


def _named(result):
    return sorted(n for n, c in RECORDS.items() if c["expect"]["result"] == result)


def _policy_of(record):
    return bc.policy(record["pins"]["policy"]["version"].split("+", 1)[0])


def test_the_stored_cases_are_the_ones_built_from_todays_table():
    built = bc.build()
    assert sorted(built) == sorted(LOADED)
    for name, case in built.items():
        assert bc.text(case) == (bc.CASES / f"{name}.json").read_text(encoding="utf-8"), name


def test_there_are_cases_of_each_kind():
    assert len(_named("agree")) >= 40
    assert len(_named("disagree")) >= 8
    assert len(_named("refused")) >= 12
    assert sorted(GRADES) == [f"grades-policy-{v}" for v in bc.POLICY_VERSIONS]


@pytest.mark.parametrize("name", _named("agree"))
def test_the_scanner_agrees_with_each_agreeing_case(name):
    case = RECORDS[name]
    record = case["evidence_record"]
    assert er.problems(record) == []
    assert er.replay_differences(record, _policy_of(record)) == []
    assert record["decision"]["verdict"] == case["expect"]["verdict"]
    assert record["decision"]["deciding_row"] == case["expect"]["deciding_row"]


@pytest.mark.parametrize("name", _named("disagree"))
def test_the_scanner_disagrees_with_each_altered_case(name):
    record = RECORDS[name]["evidence_record"]
    assert er.problems(record) == []
    assert er.replay_differences(record, _policy_of(record))


# Refusals the scanner's own record check makes as well.
FOUND_BY_PROBLEMS = {
    "content_hash",
    "record_hash",
    "hashes_form",
    "incomplete",
    "not_a_record",
    "unknown_version",
    "subject_mismatch",
    "no_canonical_form",
    "coordinator",
}


@pytest.mark.parametrize("name", _named("refused"))
def test_each_refused_case_is_defective_as_it_says(name):
    case = RECORDS[name]
    record = case["evidence_record"]
    code = case["expect"]["refusal"]
    pin = record.get("pins", {}).get("policy", {}) if isinstance(record.get("pins"), dict) else {}
    if code in FOUND_BY_PROBLEMS:
        assert er.problems(record)
    elif code == "version_0":
        assert record["record_version"] == "0"
        assert record["inputs"]["gates"]
        assert all(g["conditions"] == er.NOT_RECORDED for g in record["inputs"]["gates"])
        with pytest.raises(er.RecordRefused):
            er.replay(record)
    elif code == "inputs":
        assert er.problems(record) == []
        with pytest.raises(er.RecordRefused):
            er.replay(record, _policy_of(record))
    elif code == "policy_hash":
        document = _policy_of(record)
        sha = decision_table.policy_sha256(document)
        assert pin["sha256"] != sha or pin["version"] != f"{document['version']}+{sha[:12]}"
    elif code == "policy_file":
        data = (bc.POLICY_DIR / f"policy-{pin['version'].split('+')[0]}.json").read_bytes()
        assert pin["file_sha256"] != hashlib.sha256(data).hexdigest()
    elif code == "unsupported_policy":
        version = pin["version"].split("+")[0]
        assert version not in bc.POLICY_VERSIONS
        assert not (bc.POLICY_DIR / f"policy-{version}.json").exists()
    else:
        pytest.fail(f"no check for the refusal {code}")


@pytest.mark.parametrize("name", sorted(GRADES))
def test_each_grade_is_the_scanners_grade(name):
    case = GRADES[name]
    version = case["policy"]["version"].split("+", 1)[0]
    document = bc.policy(version)
    assert case["policy"] == bc.policy_pin(version)
    assert decision_table.validate_policy(document) == []
    assert document["asserted_max"] == case["asserted_max"]
    cells = {(c["impact"], c["basis"]): c["level"] for c in case["cells"]}
    assert cells == {
        (impact, basis): row[basis]
        for impact, row in document["grading"].items()
        for basis in decision_table.BASES
    }
    for g in case["grades"]:
        assert decision_table.grade(g["claim"], g["basis"], document) == (g["level"], g["grant"])
        assert decision_table.decided_level(g["claim"], g["basis"], document) == g["counted"]


def test_the_policy_files_are_the_policies_the_scanner_decides_with():
    assert bc.policy(decision_table.POLICY["version"]) == json.loads(
        json.dumps(decision_table.POLICY, default=list)
    )


def test_no_addition_lowers_a_verdict():
    order = list(bc.VERDICT_ORDER)
    for result in ADDITIONS["results"]:
        before = RECORDS[result["case"]]["expect"]["verdict"]
        assert order.index(result["verdict"]) >= order.index(before), result


def test_the_monotonic_family_never_lowers_the_verdict():
    family = sorted(
        (c for c in RECORDS.values() if c.get("family", {}).get("name") == "monotonic"),
        key=lambda c: c["family"]["step"],
    )
    ranks = [list(bc.VERDICT_ORDER).index(c["expect"]["verdict"]) for c in family]
    assert len(family) == len(bc.MONOTONIC_STEPS)
    assert ranks == sorted(ranks)


STORE_ID = re.compile(r"(?<![a-z])[a-p]{32}(?![a-z])")


def test_the_cases_name_no_store_extension():
    for path in bc.CASES.glob("*.json"):
        assert not STORE_ID.search(path.read_text(encoding="utf-8")), path.name
