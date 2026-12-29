"""The evidence-graded decision table (ADR 0006): policy, projection and properties.

ADR 0006 §10 lists the properties; the migration plan §3 lists the aggregation
cases. Each is a test here.
"""

import copy
import itertools
import random

import pytest

from extension_shield.governance.signal_pack import PermissionsSignalPack, SastSignalPack
from extension_shield.governance.signal_pack import SastFindingNormalized
from extension_shield.scoring import decision_table as dt
from extension_shield.scoring.decision import OrgPolicy, resolve
from extension_shield.scoring.gates import GateResult, HardGates, _pm_bundle_modules, _pm_pairing
from extension_shield.scoring.models import Decision

SUBJECT = "sha256:" + "ab" * 32
READ, SEND, KEY = "rules.form_serialization", "rules.periodic_beacon", "rules.keylogger"


def gate(gate_id, decision="WARN", **conditions):
    return GateResult(
        gate_id=gate_id,
        decision=decision,
        triggered=True,
        confidence=0.8,
        conditions={k: list(v) for k, v in conditions.items()},
    )


def sast(check_id, path="bg.js", line=10, severity="WARNING", spans=None):
    return SastFindingNormalized(
        check_id=check_id,
        file_path=path,
        line_number=line,
        severity=severity,
        message="",
        code_snippet="code();",
        spans=spans,
    )


class Rule:
    def __init__(self, rule_id, verdict="NEEDS_REVIEW", advisory=False, evidence_refs=()):
        self.rule_id, self.verdict, self.advisory = rule_id, verdict, advisory
        self.evidence_refs = list(evidence_refs)


def decide(gates=(), rules=(), findings=(), gaps=(), org_policy=None):
    decision, found, observations = dt.evaluate(
        extension_id="a" * 32,
        gate_results=gates,
        rule_results=rules,
        sast_findings=findings,
        subject_id=SUBJECT,
        coverage_gaps=list(gaps),
        org_policy=org_policy,
    )
    return decision, found, observations


def claims(found):
    return {f.claim_id for f in found}


# --- the policy document -------------------------------------------------------


def test_policy_version_3_is_valid_and_hashed():
    assert dt.validate_policy() == []
    assert dt.POLICY_VERSION.startswith("3+") and len(dt.POLICY_SHA256) == 64


@pytest.mark.parametrize(
    "change, problem",
    [
        (lambda p: p["grading"]["high"].update(static_flow="note"), "falls left to right"),
        (lambda p: p.update(asserted_max="violation"), "assertion"),
        (
            lambda p: p["claims"]["secret_sent_out"]["derive"]["requires"].append("nope"),
            "not a registered base claim",
        ),
        (
            lambda p: p["claims"]["restricted_permission"]["grant"].pop("justification"),
            "justification",
        ),
        (lambda p: p["claims"]["secret_sent_out"]["derive"].update(absent=["x"]), "presence"),
        (
            lambda p: p["sources"].update({"X.y": ("secret_sent_out", "pattern", "rule_id")}),
            "not a base claim",
        ),
    ],
)
def test_the_validator_rejects_a_broken_policy(change, problem):
    policy = copy.deepcopy(dt.POLICY)
    change(policy)
    assert any(problem in p for p in dt.validate_policy(policy))


def test_every_gate_condition_that_decides_today_reaches_a_claim():
    """A condition with no source and no derivation would be dropped silently."""
    established = {
        e["derive"]["established_by"] for e in dt.POLICY["claims"].values() if "derive" in e
    }
    assert established.isdisjoint(dt.POLICY["sources"])
    for key in established:
        assert key.split(".")[0] in {"PURPOSE_MISMATCH", "TOS_VIOLATION", "SENSITIVE_EXFIL"}


# --- grading -------------------------------------------------------------------


@pytest.mark.parametrize("claim_id", sorted(dt.POLICY["claims"]))
def test_basis_order_raising_a_basis_never_lowers_a_level(claim_id):
    ranks = [dt.LEVELS.index(dt.grade(claim_id, basis)[0]) for basis in dt.BASES]
    assert ranks == sorted(ranks)


def test_a_grant_says_so_and_applies_only_from_its_basis_up():
    assert dt.grade("restricted_permission", "declared") == ("concern", True)
    assert dt.grade("secret_sent_out", "static_indicator") == ("violation", True)
    assert dt.grade("secret_sent_out", "declared") == ("note", False)


@pytest.mark.parametrize(
    "claim_id",
    [
        "secret_read",
        "key_capture",
        "network_send",
        "malicious_behavior_pattern",
        "sensitive_common_capability",
    ],
)
def test_policy_1_a_bare_code_pattern_is_a_note(claim_id):
    """A single rule match of a read or a call; a traced flow would be a concern."""
    assert dt.grade(claim_id, "static_indicator") == ("note", False)
    assert dt.grade(claim_id, "static_flow") == ("concern", False)


def test_an_assertion_is_at_most_a_concern():
    assert dt.grade("critical_code_pattern", "asserted") == ("concern", False)


# --- the aggregation cases in migration plan §3 ----------------------------------


def test_case_1_read_and_send_placed_together_blocks():
    decision, found, _ = decide(
        [
            gate(
                "PURPOSE_MISMATCH",
                "BLOCK",
                secret_read=[READ],
                network_send=[SEND],
                secret_sent=[READ, SEND],
            )
        ],
        findings=[sast(READ), sast(SEND)],
    )
    assert decision.verdict == Decision.BLOCK and decision.deciding_row == "R3"
    sent = next(f for f in found if f.claim_id == "secret_sent_out")
    assert sent.basis == "static_indicator" and sent.qualifiers == ("co_located",)
    assert len(sent.derived_from) == 2 and sent.derivation_rule == "PURPOSE_MISMATCH.secret_sent"


def test_case_2_read_and_send_in_different_files_is_review():
    decision, found, _ = decide(
        [
            gate(
                "PURPOSE_MISMATCH",
                secret_read=[READ],
                network_send=[SEND],
                secret_with_send=[READ, SEND],
            )
        ]
    )
    assert decision.verdict == Decision.NEEDS_REVIEW and "secret_sent_out" not in claims(found)
    assert "secret_read_with_send" in claims(found)


def test_policy_1_a_read_or_a_send_alone_is_a_note():
    for conditions in (
        {"secret_read": [READ]},
        {"network_send": [SEND]},
        {"key_capture": [KEY]},
        {"malicious_pattern": ["r.x"]},
        {"common_capability": ["r.c"]},
    ):
        decision, found, _ = decide([gate("PURPOSE_MISMATCH", **conditions)])
        assert decision.verdict == Decision.ALLOW, conditions
        assert all(a.level == "note" for a in decision.assessments if a.dimension == "governance")


def test_policy_1_the_gate_records_a_read_and_a_send_that_are_apart():
    g = HardGates().evaluate_purpose_mismatch(
        {"name": "Tool", "description": "A helper"},
        SastSignalPack(
            deduped_findings=[
                sast(READ, path="content.js"),
                sast(SEND, path="background.js"),
            ],
            files_scanned=2,
            confidence=0.9,
        ),
        PermissionsSignalPack(),
    )
    assert "secret_with_send" in g.conditions and "secret_sent" not in g.conditions
    decision, found, _ = decide([g])
    assert decision.verdict == Decision.NEEDS_REVIEW
    assert "secret_read_with_send" in claims(found)


def test_case_3_an_unplaced_pair_is_not_joined():
    """Differs from the live gate by design: a missing position never satisfies a join."""
    g = HardGates().evaluate_purpose_mismatch(
        {"name": "Tool", "description": "A helper"},
        SastSignalPack(
            deduped_findings=[sast(READ, path="", spans=None), sast(SEND, path="telemetry.js")],
            files_scanned=1,
            confidence=0.9,
        ),
        PermissionsSignalPack(),
    )
    assert g.decision == "BLOCK"  # the live gate is unchanged
    assert "secret_sent_unplaced" in g.conditions and "secret_sent" not in g.conditions
    decision, found, _ = decide([g])
    assert decision.verdict == Decision.NEEDS_REVIEW
    assert "secret_sent_out" not in claims(found)


def test_case_4_and_5_named_behavior_needs_location_or_corroboration_to_block():
    weak, _, _ = decide([gate("PURPOSE_MISMATCH", malicious_pattern=["r.x"])])
    assert weak.verdict == Decision.ALLOW  # policy 1: an unlocated, uncorroborated match is a note
    strong, found, _ = decide(
        [gate("PURPOSE_MISMATCH", "BLOCK", malicious_pattern=["r.x"], malicious_confirmed=["r.x"])]
    )
    assert strong.verdict == Decision.BLOCK
    assert "malicious_behavior_confirmed" in claims(found)


def test_case_6_privileged_bridge_blocks_on_declarations_alone_by_grant():
    decision, found, _ = decide(
        [
            gate(
                "TOS_VIOLATION",
                "BLOCK",
                restricted_permission=["proxy"],
                open_external_connect=["externally_connectable"],
                privileged_bridge=["proxy"],
            )
        ]
    )
    assert decision.verdict == Decision.BLOCK
    bridge = next(f for f in found if f.claim_id == "privileged_bridge")
    assert bridge.basis == "declared" and dt.grade(bridge.claim_id, bridge.basis) == (
        "violation",
        True,
    )


def test_case_7_exposure_count_is_a_review_by_grant():
    decision, found, _ = decide(
        [
            gate(
                "SENSITIVE_EXFIL",
                sensitive_permission=["cookies"],
                no_privacy_policy=["privacy policy"],
                exposure=["2 of 3"],
            )
        ]
    )
    assert decision.verdict == Decision.NEEDS_REVIEW
    exposure = next(f for f in found if f.claim_id == "undisclosed_data_exposure")
    assert exposure.basis == "declared" and len(exposure.derived_from) == 2


def test_case_8_one_rule_matching_twice_at_one_place_is_one_support():
    _, once, obs_once = decide(findings=[sast("r.a", severity="ERROR")])
    _, twice, obs_twice = decide(findings=[sast("r.a", severity="ERROR")] * 2)
    assert once == twice and obs_once == obs_twice


def test_case_11_a_violation_with_partial_coverage_blocks():
    decision, _, _ = decide(
        [gate("CRITICAL_SAST", "BLOCK", critical_match=["r.eval"])],
        findings=[sast("r.eval", severity="CRITICAL")],
        gaps=["2 code units not analyzed"],
    )
    assert decision.verdict == Decision.BLOCK and decision.deciding_row == "R3"
    assert all(a.coverage == "partial" for a in decision.assessments)


def test_case_12_clean_evidence_never_dilutes_a_concern():
    base = [
        gate(
            "PURPOSE_MISMATCH",
            key_capture=[KEY],
            network_send=[SEND],
            keys_with_send=[KEY, SEND],
        )
    ]
    decision, _, _ = decide(base)
    more, _, _ = decide(base, findings=[sast(f"r.w{i}") for i in range(50)])
    assert decision.verdict == more.verdict == Decision.NEEDS_REVIEW


# --- residual matches, rulepacks and coverage -------------------------------------


def test_residual_rule_a_grades_by_severity():
    error, _, _ = decide(findings=[sast("r.unknown", severity="ERROR")])
    warning, _, _ = decide(findings=[sast("r.unknown", severity="WARNING")] * 30)
    assert error.verdict == Decision.NEEDS_REVIEW and warning.verdict == Decision.ALLOW


def test_a_match_a_gate_used_is_not_also_residual():
    _, found, _ = decide(
        [gate("PURPOSE_MISMATCH", key_capture=[KEY])], findings=[sast(KEY, severity="ERROR")]
    )
    assert claims(found) == {"key_capture"}


def test_rulepack_results_keep_their_class():
    decision, found, _ = decide(rules=[Rule("PSA::R1", "BLOCK"), Rule("BASE::R9", advisory=True)])
    assert decision.verdict == Decision.BLOCK
    assert claims(found) == {"rulepack.block:PSA::R1", "rulepack.advisory:BASE::R9"}
    advisory, _, _ = decide(rules=[Rule("BASE::R9", advisory=True)])
    assert advisory.verdict == Decision.ALLOW


def test_a_coverage_gap_reviews_and_names_itself():
    decision, _, _ = decide(gaps=["SAST scan failed"])
    assert (decision.verdict, decision.deciding_row) == (Decision.NEEDS_REVIEW, "R5")
    assert "SAST scan failed" in decision.reasons and decision.insufficient_data


def test_a_clean_package_with_full_coverage_is_allowed_with_the_scope_note():
    decision, _, _ = decide(findings=[sast("r.w", severity="INFO")])
    assert (decision.verdict, decision.deciding_row) == (Decision.ALLOW, "R6")
    assert decision.policy_version == dt.POLICY_VERSION
    assert any("Limited to the checks performed" in r for r in decision.reasons)


def test_organization_rows_come_first():
    block = OrgPolicy(block_ids={"a" * 32})
    allow = OrgPolicy(allow_ids={"a" * 32})
    assert decide(org_policy=block)[0].deciding_row == "R1"
    exception = decide([gate("CRITICAL_SAST", "BLOCK", critical_match=["r"])], org_policy=allow)
    assert (exception[0].verdict, exception[0].deciding_row) == (Decision.ALLOW, "R2")


# --- provenance ----------------------------------------------------------------


def test_basis_provenance_follows_the_run_method_only():
    _, found, observations = decide(
        [
            gate(
                "TOS_VIOLATION",
                "BLOCK",
                restricted_permission=["proxy"],
                restricted_capability_code=["r.proxy"],
                restricted_capability_in_use=["proxy"],
            )
        ],
        findings=[sast("r.proxy", severity="ERROR")],
    )
    by_claim = {f.claim_id: f for f in found}
    for f in found:
        methods = {observations[i].method for i in f.observation_ids}
        if not f.derived_from:
            assert {dt.METHOD_BASIS[m] for m in methods} == {f.basis}
        assert all(observations[i].subject_id == SUBJECT for i in f.observation_ids)
    assert by_claim["restricted_permission"].basis == "declared"
    in_use = by_claim["restricted_capability_in_use"]
    assert in_use.basis == "static_indicator"  # the behavioral input, not the declaration
    assert (
        observations[by_claim["restricted_capability_code"].observation_ids[0]].locator
        == "bg.js:10"
    )


def test_observation_ids_are_stable_across_runs():
    args = dict(gates=[gate("PURPOSE_MISMATCH", key_capture=[KEY])], findings=[sast(KEY)])
    assert decide(**args)[2].keys() == decide(**args)[2].keys()


# --- resolve() in table mode ---------------------------------------------------------


def assessments(levels, coverage="complete"):
    return tuple(
        dt.Assessment(
            d,
            lv,
            coverage,
            (f"{d}-finding",) if lv != "none" else (),
            ("gap",) if coverage != "complete" else (),
        )
        for d, lv in zip(dt.DIMENSIONS, levels)
    )


ALL = list(itertools.product(dt.LEVELS, repeat=3))
RANK = {Decision.ALLOW: 0, Decision.NEEDS_REVIEW: 1, Decision.BLOCK: 2}


@pytest.mark.parametrize("coverage", ["complete", "partial", "none"])
def test_total_monotone_and_attributable_over_every_level_combination(coverage):
    for levels in ALL:
        d = resolve(assessments=assessments(levels, coverage), policy_version="0")
        assert d.deciding_row in {"R3", "R4", "R5", "R6"}
        if d.deciding_row == "R5":
            assert all(a.missing for a in d.assessments)
        elif d.verdict != Decision.ALLOW:
            level = "violation" if d.deciding_row == "R3" else "concern"
            assert all(a.deciding_finding_ids for a in d.assessments if a.level == level)
            assert any(a.level == level for a in d.assessments) and d.reasons
        for i, level in enumerate(levels):
            for higher in dt.LEVELS[dt.LEVELS.index(level) :]:
                worse = list(levels)
                worse[i] = higher
                worse_d = resolve(assessments=assessments(worse, coverage), policy_version="0")
                assert RANK[worse_d.verdict] >= RANK[d.verdict]


def test_coverage_never_conceals_a_violation_and_less_is_never_more_permissive():
    for levels in ALL:
        verdicts = [
            resolve(assessments=assessments(levels, c)).verdict
            for c in ("complete", "partial", "none")
        ]
        assert RANK[verdicts[0]] <= RANK[verdicts[1]] == RANK[verdicts[2]]
        if "violation" in levels:
            assert set(verdicts) == {Decision.BLOCK}


def test_coverage_never_changes_a_level():
    gates = [gate("PURPOSE_MISMATCH", key_capture=[KEY])]
    full = decide(gates)[0].assessments
    partial = decide(gates, gaps=["gap"])[0].assessments
    assert [a.level for a in full] == [a.level for a in partial]


def test_table_mode_takes_no_number_and_no_gate():
    for extra in (
        dict(overall_score=10),
        dict(security_score=90),
        dict(privacy_score=50),
        dict(overall_confidence=0.1),
        dict(insufficient_data=True),
    ):
        # resolve() has no score, confidence or insufficient-data input at all.
        with pytest.raises(TypeError):
            resolve(assessments=assessments(("none",) * 3), **extra)
    for extra in (
        dict(blocking_gates=[gate("CRITICAL_SAST", "BLOCK")]),
        dict(baseline_review_reasons=["x"]),
    ):
        with pytest.raises(ValueError):
            resolve(assessments=assessments(("none",) * 3), **extra)
    with pytest.raises(ValueError):
        resolve(assessments=assessments(("none",) * 2))
    with pytest.raises(TypeError):
        resolve(extension_id="x", overall_score=50)


def test_monotone_adding_any_finding_never_loosens_the_verdict():
    rng = random.Random(6)
    sources = sorted(dt.POLICY["sources"]) + sorted(
        e["derive"]["established_by"] for e in dt.POLICY["claims"].values() if "derive" in e
    )
    for _ in range(300):
        picked = rng.sample(sources, rng.randint(0, 5))
        extra = rng.choice(sources)
        conditions = {}
        for key in picked:
            gate_id, code = key.split(".")
            conditions.setdefault(gate_id, {})[code] = [f"item-{code}"]

        def run(conds):
            return decide([gate(g, **c) for g, c in conds.items()])[0].verdict

        before = run(conditions)
        gate_id, code = extra.split(".")
        more = copy.deepcopy(conditions)
        more.setdefault(gate_id, {})[code] = [f"item-{code}"]
        assert RANK[run(more)] >= RANK[before]


def test_repetition_proof_duplicated_observations_never_change_a_level():
    rng = random.Random(7)
    for _ in range(50):
        findings = [
            sast(
                f"r.{rng.randint(0, 5)}",
                severity=rng.choice(["ERROR", "WARNING"]),
                line=rng.randint(1, 3),
            )
            for _ in range(rng.randint(1, 6))
        ]
        a = decide(findings=findings)[0]
        b = decide(findings=findings + findings[: rng.randint(1, len(findings))])[0]
        assert [x.level for x in a.assessments] == [x.level for x in b.assessments]
        assert a.verdict == b.verdict


# --- the gate's pairing, which the table reads ----------------------------------------


@pytest.mark.parametrize(
    "read, send, expected",
    [
        (("a.js", [[10, 20]]), ("a.js", [[30, 40]]), "located"),
        (("a.js", [[10, 20]]), ("a.js", [[90_000, 90_010]]), None),
        (("a.js", [[10, 20]]), ("b.js", [[30, 40]]), None),
        (("a.js", None), ("a.js", [[30, 40]]), "unplaced"),
        (("", [[10, 20]]), ("a.js", [[30, 40]]), "unplaced"),
        (("", [[10, 20]]), ("a.js", [[90_000, 90_010]]), None),
    ],
)
def test_pairing_tells_a_placed_pair_from_an_assumed_one(read, send, expected):
    r = sast(READ, path=read[0], spans=read[1])
    s = sast(SEND, path=send[0], spans=send[1])
    assert _pm_pairing([r], [s]) == expected


@pytest.mark.parametrize(
    "read_path, modules, expected",
    [
        ("a.js", [[[10, 20], [0, 25]], [[30, 40], [25, 60]]], None),
        ("a.js", [[[10, 20], [0, 60]], [[30, 40], [0, 60]]], "located"),
        ("a.js", [[[10, 20], [0, 60]], [[30, 40], [28, 60]]], "located"),  # one inside the other
        ("a.js", [[[10, 20], [0, 25]], [[30, 41], [25, 60]]], "located"),  # not this send
        ("a.js", [[[10, 20], [0, 25]]], "located"),
        ("a.js", [], "located"),
        ("", [[[10, 20], [0, 25]], [[30, 40], [25, 60]]], "unplaced"),
    ],
)
def test_two_modules_of_a_bundle_pair_like_two_files(read_path, modules, expected):
    r = sast(READ, path=read_path, spans=[[10, 20]])
    s = sast(SEND, path="a.js", spans=[[30, 40]])
    pack = SastSignalPack(flow_coverage={"ran": True, "bundle_modules": {"a.js": modules}})
    assert _pm_pairing([r], [s], _pm_bundle_modules(pack)) == expected
