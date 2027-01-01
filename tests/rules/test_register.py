"""The rule register: every rule has a row, and no result is above the standard.

ADR 0008, §2.5 (what evidence allows), §2.8 (sources) and §2.9 (the register).
"""

from collections import Counter
from datetime import date

import pytest

from tests.rules import code_map

REGISTER = code_map.load_register()
ROWS = {row["id"]: row for row in REGISTER["rules"]}
EXCEPTIONS = {entry["rule"]: entry for entry in code_map.load_exceptions()["exceptions"]}
GATE_ROWS = {rule_id for rule_id, row in ROWS.items() if "conditions" in row}
FIELDS = {
    "id", "kind", "area", "question", "sources", "evidence", "proves", "needs_network_check",
    "today", "strongest", "claims", "status",
}
OPTIONAL = {
    "grant", "conditions", "readers", "leftover_rule_only", "source_forbids_the_act", "changed_in",
    "fixtures", "twin", "origin",
}

# The strongest result each kind of evidence can ever give (ADR 0008, §2.5).
CEILING = {
    "declared": "review", "pattern": "review", "joined": "review",
    "flow": "block", "words": "note", "inherits": "block",
}

# The first exception list, less the rules removed since. It may only get shorter:
# adding an entry needs an owner decision (ADR 0008, §2.9).
FIRST_EXCEPTIONS = {
    "CRITICAL_SAST.high_blocking_behavior",
    "CWS_LIMITED_USE::R2",
    "CWS_LIMITED_USE::R4",
    "CWS_LIMITED_USE::R6",
    "CWS_LIMITED_USE::R8",
    "ENTERPRISE_GOV_BASELINE::R3",
    "ENTERPRISE_GOV_BASELINE::R4",
    "ENTERPRISE_GOV_BASELINE::R6",
    "PROTECTED_SERVICE_AUTOMATION::R1",
    "PROTECTED_SERVICE_AUTOMATION::R2",
    "PROTECTED_SERVICE_AUTOMATION::R3",
    "PROTECTED_SERVICE_AUTOMATION::R4",
    "PROTECTED_SERVICE_AUTOMATION::R5",
    "PROTECTED_SERVICE_AUTOMATION::R6",
    "PURPOSE_MISMATCH.read_and_send",
    "TOS_VIOLATION.open_external_connect",
    "TOS_VIOLATION.protected_service",
    "TOS_VIOLATION.restricted_capability",
    "banking.auto_transfer.silent_payment",
    "banking.cred_sniff.password_input_hooks",
    "banking.csp.disable_or_weaken",
    "banking.ext.webrequest.redirect",
    "banking.form_hijack.submit_intercept",
    "banking.obfuscation.eval_newfunc",
    "c2.exfiltration.url_and_userid",
    "c2.infrastructure.fallback_loop",
    "c2.infrastructure.server_list",
    "cookie.theft.cookie_exfiltration",
    "credential.theft.clipboard_hijack",
    "credential.theft.password_extraction",
    "suspicious.random_domain_pattern",
    "tracking.persistent_user_id",
}


def _above(result, limit):
    return code_map.RESULTS.index(result) > code_map.RESULTS.index(limit)


def test_every_rule_has_one_row():
    known = set(code_map.code_rules()) | set(code_map.rulepack_rules()) | set(code_map.TRIAL_RULES)
    assert not [rule_id for rule_id, n in Counter(r["id"] for r in REGISTER["rules"]).items() if n > 1]
    assert set(ROWS) - GATE_ROWS == known


def test_every_gate_condition_the_policy_reads_has_a_row():
    listed = Counter(c for rule_id in GATE_ROWS for c in ROWS[rule_id]["conditions"])
    assert not [name for name, n in listed.items() if n > 1]
    # The other conditions feed the claims of single code rules, on those rules' rows.
    by_rule = {
        claim for row in ROWS.values() if row["kind"] == "fact"
        for found in row["claims"].values() for claim in found
    }
    policy = code_map.dt.POLICY
    for name in code_map.all_conditions() - set(listed):
        assert policy["sources"][name][0] in by_rule, name
    assert set(listed) <= code_map.all_conditions()


@pytest.mark.parametrize("rule_id", sorted(ROWS))
def test_a_row_is_complete(rule_id):
    row = ROWS[rule_id]
    assert FIELDS <= set(row) <= FIELDS | OPTIONAL
    assert row["kind"] in ("fact", "question")
    assert row["area"] in code_map.dt.DIMENSIONS
    assert row["today"] in code_map.RESULTS and row["strongest"] in code_map.RESULTS
    assert row["status"] in ("trial", "live")
    assert set(row["sources"]) <= set(REGISTER["sources"])


@pytest.mark.parametrize("rule_id", sorted(ROWS))
def test_today_is_the_strongest_of_the_rows_claims(rule_id):
    results = [r for found in ROWS[rule_id]["claims"].values() for r in found.values()]
    # A rule on trial may reach no claim at all.
    assert results or ROWS[rule_id]["status"] == "trial"
    assert ROWS[rule_id]["today"] == max(results or ["none"], key=code_map.RESULTS.index)


def test_a_rule_on_trial_gives_a_note_at_most():
    """ADR 0008, §2.10."""
    for rule_id, row in ROWS.items():
        assert row["status"] == "live" or not _above(row["today"], "note"), rule_id


@pytest.mark.parametrize("rule_id", sorted(ROWS))
def test_the_strongest_result_fits_the_evidence(rule_id):
    row = ROWS[rule_id]
    limit = CEILING[row["evidence"]]
    if row.get("source_forbids_the_act"):
        assert row["evidence"] == "pattern" and row["sources"]
        limit = "block"
    assert not _above(row["strongest"], limit)
    if row["evidence"] == "declared" and row["strongest"] == "review":
        assert set(row["grant"]) == {"by", "date"}


@pytest.mark.parametrize("rule_id", sorted(ROWS))
def test_a_result_above_the_standard_is_on_the_exception_list(rule_id):
    row = ROWS[rule_id]
    unsourced = _above(row["today"], "note") and not row["sources"] and row["evidence"] != "inherits"
    above = _above(row["today"], row["strongest"])
    assert (above or unsourced) == (rule_id in EXCEPTIONS)


def test_every_code_rule_names_the_origin_of_its_pattern():
    with_origin = {rule_id for rule_id, row in ROWS.items() if "origin" in row}
    assert with_origin == set(code_map.code_rules()) | set(code_map.TRIAL_FLOW_RULES)
    for rule_id in with_origin:
        origin = ROWS[rule_id]["origin"]
        assert set(origin) == {"project", "licence", "pattern"} and all(origin.values()), rule_id
        assert origin["pattern"] in ("theirs", "changed", "ours"), rule_id
        assert (origin["pattern"] == "ours") == (origin["project"] == "ExtensionShield"), rule_id


def test_a_rulepack_rule_cites_the_opened_sources_of_its_row():
    for rule_id, rule in code_map.rulepack_rules().items():
        assert rule["citations"] == ROWS[rule_id]["sources"], rule_id


def test_the_notice_credits_every_project_a_pattern_comes_from():
    notice = (code_map.ROOT / "docs" / "NOTICE").read_text(encoding="utf-8")
    projects = {row["origin"]["project"] for row in ROWS.values() if "origin" in row}
    assert not [project for project in projects if project not in notice]


def test_critical_severity_needs_a_row_that_allows_block():
    for rule_id, rule in code_map.code_rules().items():
        if rule["severity"] == "CRITICAL" and ROWS[rule_id]["strongest"] != "block":
            assert rule_id in EXCEPTIONS, rule_id


def test_the_exception_list_is_dated_and_only_gets_shorter():
    assert set(EXCEPTIONS) <= FIRST_EXCEPTIONS
    for rule_id, entry in EXCEPTIONS.items():
        assert set(entry) == {"rule", "today", "allowed", "proposed_change", "review_by"}
        assert (entry["today"], entry["allowed"]) == (
            ROWS[rule_id]["today"], ROWS[rule_id]["strongest"],
        )
        assert entry["proposed_change"].strip(), rule_id
        assert date.fromisoformat(entry["review_by"]) >= date.today(), rule_id


def test_every_source_names_a_page_a_section_and_a_date():
    used = {key for row in ROWS.values() for key in row["sources"]}
    assert used == set(REGISTER["sources"])
    for key, source in REGISTER["sources"].items():
        assert set(source) == {"title", "section", "url", "read"}, key
        assert source["url"].startswith("https://") and source["section"], key
        assert date.fromisoformat(source["read"]) <= date.today(), key
