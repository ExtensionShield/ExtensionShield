"""The phase 3 policy comparison decides saved evidence under each candidate policy."""

import copy

import pytest

from extension_shield.scoring import decision_table as dt
from scripts.scoring import evidence_bundles as eb
from scripts.scoring import policy_comparison as pc
from tests.scoring.test_evidence_bundles import BLOCK_STATE, REVIEW_STATE, _record, _state

CANDIDATE_NAMES = [
    "table_residual_a",
    "table_residual_b",
    "table_no_declared_grants",
    "table_common_capability_note",
]


def _changed_paths(a, b, prefix=""):
    if isinstance(a, dict) and isinstance(b, dict):
        out = []
        for key in sorted(set(a) | set(b)):
            out += _changed_paths(a.get(key), b.get(key), f"{prefix}/{key}")
        return out
    return [] if a == b else [prefix]


def _warning_state():
    state = copy.deepcopy(_state(permissions=("storage",)))
    finding = state["analysis_results"]["javascript_analysis"]["sast_findings"]["background.js"][0]
    finding["extra"]["severity"] = "WARNING"
    return state


def _packaged(state, sha):
    record = _record(state)
    record["package"] = {"file": f"{sha[:4]}.crx", "sha256": sha}
    record["listing"] = {"title": "Private Title", "listed_version": "9.9.9"}
    return record


BLOCK_SHA, REVIEW_SHA = "b" * 64, "c" * 64


@pytest.fixture(name="bundle_dir")
def _bundle_dir(tmp_path):
    folder = tmp_path / "set"
    folder.mkdir()
    eb.write_gz_json(folder / "block.json.gz", _packaged(BLOCK_STATE, BLOCK_SHA))
    eb.write_gz_json(folder / "review.json.gz", _packaged(REVIEW_STATE, REVIEW_SHA))
    eb.write_gz_json(folder / "refused.json.gz", {"governance_bundle": None})
    return folder


# --- the candidate policies ------------------------------------------------------


def test_the_five_documented_policies_are_compared():
    candidates = pc.policies()
    assert list(candidates) == CANDIDATE_NAMES
    assert candidates["table_residual_a"] is dt.POLICY
    assert len({dt.policy_sha256(p) for p in candidates.values()}) == 4
    for policy in candidates.values():
        assert dt.validate_policy(policy) == []


def test_building_candidates_leaves_the_default_policy_alone():
    pc.policies()
    assert dt.policy_sha256(dt.POLICY) == dt.POLICY_SHA256


def test_each_candidate_changes_only_what_it_names():
    candidates = pc.policies()
    assert _changed_paths(dt.POLICY, candidates["table_residual_b"]) == [
        "/claims/unclassified_code_finding.warning/impact",
        "/version",
    ]
    # Policy version 1 grades the claim as a note already: only the name changes.
    assert _changed_paths(dt.POLICY, candidates["table_common_capability_note"]) == ["/version"]
    changed = _changed_paths(dt.POLICY, candidates["table_no_declared_grants"])
    assert changed[-1] == "/version"
    assert changed[:-1] and all(path.endswith("/grant/from") for path in changed[:-1])
    entries = list(candidates["table_no_declared_grants"]["claims"].values()) + list(
        candidates["table_no_declared_grants"]["rulepack"].values()
    )
    assert not [e for e in entries if e.get("grant", {}).get("from") == "declared"]


def test_a_candidate_records_its_own_policy_version():
    row = pc.decide_all(_record(REVIEW_STATE), pc.policies())
    versions = {name: row["models"][name]["policy_version"] for name in CANDIDATE_NAMES}
    assert versions["table_residual_a"] == dt.POLICY_VERSION
    assert versions["table_residual_b"].startswith(f"{dt.POLICY['version']}-residual-b+")
    assert len(set(versions.values())) == 4  # same document, other name: still distinct


# --- one bundle --------------------------------------------------------------------


def test_every_policy_decides_the_same_saved_evidence():
    row = pc.decide_all(_record(BLOCK_STATE), pc.policies())
    assert row["live_matches_bundle"]
    assert row["models"]["current"]["verdict"] == "BLOCK"
    assert row["models"]["table_residual_a"]["verdict"] == "BLOCK"
    assert row["models"]["table_residual_a"]["row"] == "R3"
    # The block rests on declarations alone, so it does not survive without the grant.
    assert row["models"]["table_no_declared_grants"]["verdict"] == "NEEDS_REVIEW"


def test_a_change_names_the_regraded_claim_that_decided_it():
    row = pc.decide_all(_record(BLOCK_STATE), pc.policies())
    driver = pc.driver(row["models"], "table_no_declared_grants", row["cause"])
    decisive = [c for c in driver["regraded"] if c["decisive"]]
    assert {"claim": "privileged_bridge", "basis": "declared", "from": "violation"}.items() <= (
        decisive[0].items()
    )
    assert driver["before"]["row"] == "R3" and driver["after"]["row"] == "R4"
    assert "live_decided_by" not in driver


def test_residual_rule_b_grades_a_warning_match_as_a_concern():
    row = pc.decide_all(_record(_warning_state()), pc.policies())
    claim = "unclassified_code_finding.warning"
    assert row["models"]["table_residual_a"]["findings"][claim]["level"] == "note"
    assert row["models"]["table_residual_b"]["findings"][claim]["level"] == "concern"
    assert [pc._claim(i) for i in row["models"]["table_residual_b"]["deciding"]] == [claim]


def test_claim_sources():
    assert pc.claim_source("rulepack.review:CWS_LIMITED_USE::R4") == "rulepack"
    assert pc.claim_source("unclassified_code_finding.error") == "residual"
    assert pc.claim_source("network_send") == "gate"


def test_listing_dependent_claims():
    rules = pc.listing_rules()
    assert "ENTERPRISE_GOV_BASELINE::R10" in rules
    assert "ENTERPRISE_GOV_BASELINE::R1" not in rules
    plain = {"derived_from": []}
    assert pc.rests_on_listing("no_privacy_policy", plain, rules)
    assert pc.rests_on_listing("exposure", {"derived_from": ["no_privacy_policy"]}, rules)
    assert pc.rests_on_listing("rulepack.advisory:ENTERPRISE_GOV_BASELINE::R10", plain, rules)
    assert not pc.rests_on_listing("network_send", plain, rules)


# --- the report --------------------------------------------------------------------


def test_report_on_a_folder(bundle_dir):
    report = pc.compare_policies([bundle_dir])
    assert all(report["criteria"].values())
    assert report["accuracy_against_independent_labels"] == "not measured"
    summary = report["sets"]["set"]
    assert summary["decided"] == 2
    assert list(summary["policies"]) == ["current"] + CANDIDATE_NAMES
    assert summary["policies"]["table_residual_a"]["changed"]["count"] == 0
    assert "policy_agreement" not in summary["policies"]["current"]
    changes = [(c["policy"], c["from"], c["to"], c["kind"]) for c in report["changes"]]
    assert changes == [("table_no_declared_grants", "BLOCK", "NEEDS_REVIEW", "relaxes")]
    # Relaxing a block to a review is reported; only a move to ALLOW needs acceptance.
    assert "accepted_by_owner" not in report["changes"][0]
    assert report["inputs"]["policies"]["table_no_declared_grants"]["status"] == "eligible"


def test_report_is_the_same_for_the_same_inputs(bundle_dir):
    first, second = pc.compare_policies([bundle_dir]), pc.compare_policies([bundle_dir])
    assert first["report_sha256"] == second["report_sha256"]
    assert eb.canonical(first) == eb.canonical(second)


def test_listing_for_another_version_is_flagged(bundle_dir):
    report = pc.compare_policies([bundle_dir])
    flagged = {c["package"]: c for c in report["listing_version_cautions"]}
    base = pc.decide_all(_packaged(BLOCK_STATE, BLOCK_SHA), pc.policies())["models"][pc.BASELINE]
    rules = pc.listing_rules()
    expected = any(
        pc.rests_on_listing(pc._claim(i), base["findings"][pc._claim(i)], rules)
        for i in base["deciding"]
    )
    assert (BLOCK_SHA[:12] in flagged) == expected


def test_policy_agreement_with_the_owner_key(bundle_dir, tmp_path):
    key = tmp_path / "key.csv"
    key.write_text(
        "package_sha256,expected_verdict,reason\n"
        f"{BLOCK_SHA},review,native bridge is expected for this tool\n"
        f"{REVIEW_SHA},,\n"
        f"{'d' * 64},ALLOW,not in this set\n",
        encoding="utf-8",
    )
    report = pc.compare_policies([bundle_dir], key)
    assert report["inputs"]["answer_key"]["expectations"] == 2
    policies = report["sets"]["set"]["policies"]
    assert policies["current"]["policy_agreement"]["count"] == 0
    assert policies["current"]["policy_agreement"]["of"] == 1
    assert policies["table_no_declared_grants"]["policy_agreement"]["count"] == 1
    assert report["changes"][0]["expected_verdict"] == "NEEDS_REVIEW"
    assert report["accuracy_against_independent_labels"] == "not measured"


def test_an_unknown_expected_verdict_is_refused(tmp_path):
    key = tmp_path / "key.csv"
    key.write_text(f"package_sha256,expected_verdict\n{BLOCK_SHA},safe\n", encoding="utf-8")
    with pytest.raises(ValueError):
        pc.read_answer_key(key)


def test_the_committed_record_names_no_package(bundle_dir):
    text = pc.markdown(pc.compare_policies([bundle_dir]))
    assert "Private Title" not in text
    assert "abcdefghijklmnop" not in text
    assert BLOCK_SHA[:12] in text and BLOCK_SHA[:13] not in text
    assert "not measured" in text


# --- hand-built rows: the stop rule and the claim breakdown ----------------------


def _model(verdict, row, claims=(), coverage="complete", granted=()):
    level = {"R3": "violation", "R4": "concern"}.get(row, "note")
    return {
        "verdict": verdict,
        "row": row,
        "deciding": [f"{c}#00000000" for c in claims] if row in ("R3", "R4") else [],
        "rests_on_grant": bool(claims) and set(claims) <= set(granted),
        "levels": {"security": level if claims else "none"},
        "coverage": coverage,
        "findings": {
            c: {"level": level, "basis": "declared", "grant": c in granted, "derived_from": []}
            for c in claims
        },
    }


def _hand_row(sha, baseline, relaxed=None, cause="rule_or_gate"):
    current = {**_model(baseline["verdict"], "hard_gate"), "findings": {}, "levels": {}}
    models = {"current": current}
    for name in CANDIDATE_NAMES:
        models[name] = copy.deepcopy(baseline)
    if relaxed:
        models["table_common_capability_note"] = relaxed
    return {
        "set": "hand",
        "bundle": f"{sha[:4]}.json.gz",
        "package_sha256": sha,
        "extension_id": "x",
        "title": "Hand Built",
        "listing_version_differs": False,
        "live_matches_bundle": True,
        "cause": cause,
        "models": models,
    }


@pytest.mark.parametrize("expected, status", [("", "out"), ("BLOCK", "out"), ("ALLOW", "eligible")])
def test_a_review_may_become_allow_only_where_the_owner_accepted_it(
    tmp_path, monkeypatch, expected, status
):
    review = _model("NEEDS_REVIEW", "R4", ["sensitive_common_capability"], granted=["x"])
    allow = _model("ALLOW", "R6", ["sensitive_common_capability"])
    monkeypatch.setattr(pc, "_bundle_rows", lambda *_: [_hand_row("e" * 64, review, allow)])
    key = tmp_path / "key.csv"
    key.write_text(f"package_sha256,expected_verdict\n{'e' * 64},{expected}\n", encoding="utf-8")
    report = pc.compare_policies([tmp_path / "hand"], key)
    candidate = report["inputs"]["policies"]["table_common_capability_note"]
    assert candidate["relaxes_to_allow"] == 1
    assert candidate["status"] == status
    assert report["inputs"]["policies"]["table_residual_a"]["status"] == "eligible"
    change = report["changes"][0]
    assert change["accepted_by_owner"] is (expected == "ALLOW")
    assert [c["claim"] for c in change["driver"]["regraded"] if c["decisive"]] == [
        "sensitive_common_capability"
    ]
    assert all(report["criteria"].values())


def test_a_threshold_only_verdict_is_listed(tmp_path, monkeypatch):
    allow = _model("ALLOW", "R6")
    row = _hand_row("f" * 64, allow, cause="threshold")
    row["models"]["current"]["verdict"] = "NEEDS_REVIEW"
    monkeypatch.setattr(pc, "_bundle_rows", lambda *_: [row])
    report = pc.compare_policies([tmp_path / "hand"])
    assert [t["live_decided_by"] for t in report["threshold_only"]] == ["threshold"]
    assert {c["driver"]["live_decided_by"] for c in report["changes"]} == {"threshold"}
    assert report["criteria"]["every_change_has_a_driver"]
    # No owner acceptance: every candidate that allows it is out.
    assert {p["status"] for p in report["inputs"]["policies"].values()} == {"out"}


def test_claim_breakdown_counts_alone_and_joint_decisions():
    gate, rule = "network_send", "rulepack.review:CWS_LIMITED_USE::R4"
    rows = [
        _hand_row("1" * 64, _model("NEEDS_REVIEW", "R4", [gate], granted=[gate])),
        _hand_row("2" * 64, _model("NEEDS_REVIEW", "R4", [gate, rule])),
        _hand_row("3" * 64, _model("NEEDS_REVIEW", "R4", [rule], coverage="partial")),
        _hand_row("4" * 64, _model("BLOCK", "R3", [gate])),
        _hand_row("5" * 64, _model("NEEDS_REVIEW", "R5", coverage="partial")),
        _hand_row("6" * 64, _model("ALLOW", "R6")),
    ]
    out = pc.claim_breakdown(rows)
    reviews = out["reviews"]
    assert reviews["decided"] == 3
    assert reviews["by_source"] == {"gate": 1, "gate+rulepack": 1, "rulepack": 1}
    assert reviews["claims"][gate] == {
        "decides": 2,
        "alone": 1,
        "jointly": 1,
        "by_grant": 1,
        "allow_if_note": 1,
    }
    # Alone, but coverage is partial: still a review without it.
    assert reviews["claims"][rule]["alone"] == 1
    assert reviews["claims"][rule]["allow_if_note"] == 0
    assert reviews["allow_if_every_claim_of_a_source_were_a_note"] == {
        "gate": 1,
        "rulepack": 0,
        "residual": 0,
    }
    assert out["blocks"]["decided"] == 1 and out["blocks"]["claims"][gate]["alone"] == 1
    assert out["coverage_reviews"] == 1


def test_wilson_interval():
    assert pc.wilson(0, 0) is None
    low, high = pc.wilson(30, 30)
    assert high == 1.0 and 0.88 < low < 0.89
    low, high = pc.wilson(5, 10)
    assert low < 0.5 < high
