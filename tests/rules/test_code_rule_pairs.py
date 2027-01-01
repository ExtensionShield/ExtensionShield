"""Each bundled rule for code against a bad example and a harmless twin, on real Semgrep.

ADR 0008, §2.6. The pairs are in tests/rules/pairs/<rule id>/. The register says
whether the rule matches the twin too (`twin: matches`) or not (`twin: quiet`).
Both record what the rule does today, so a change to a rule fails here until its
row changes in the same commit. No package is downloaded and no network is used.
"""

import os
import shutil
from pathlib import Path

import pytest

from extension_shield.core.analyzers import outside_calls
from extension_shield.core.analyzers.sast import JavaScriptAnalyzer
from extension_shield.governance.signal_pack import sanitize_code_snippet
from tests.rules import code_map
from tests.rules.crafted_scan import scan

PAIRS = Path(__file__).resolve().parent / "pairs"
ROWS = {row["id"]: row for row in code_map.load_register()["rules"]}
PAIRED = sorted(rule_id for rule_id in code_map.code_rules() if "fixtures" in ROWS[rule_id])
INSTALLED = JavaScriptAnalyzer._is_semgrep_installed()
requires_semgrep = pytest.mark.skipif(not INSTALLED, reason="semgrep not installed")


def _analyze(root, scripts):
    """Run the real analyzer on a package of these scripts, all named by the manifest."""
    root.mkdir(parents=True, exist_ok=True)
    for name, source in scripts.items():
        target = root / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
    manifest = {
        "manifest_version": 3, "name": "Tool", "version": "1.0",
        "content_scripts": [{"matches": ["https://site.example/*"], "js": sorted(scripts)}],
    }
    return JavaScriptAnalyzer().analyze(str(root), manifest=manifest)


@pytest.fixture(scope="module")
def matches(tmp_path_factory):
    """One run over every pair: {file: {rule id}}, and the raw findings."""
    scripts = {f"{p.parent.name}/{p.name}": p for p in sorted(PAIRS.glob("*/*.js"))}
    result = _analyze(tmp_path_factory.mktemp("pairs") / "package", scripts)
    assert not result["scan_error"] and result["coverage"]["state"] == "complete"
    assert result["flow_coverage"]["incomplete"] == []
    raw = [
        (path, item)
        for part in ("sast_findings", "flow_findings")
        for path, items in result[part].items()
        for item in items
    ]
    # The text check reads its own pair, file by file.
    for path in sorted(PAIRS.glob(f"{outside_calls.RULE['id']}/*.js")):
        item = outside_calls.finding(str(path), f"{path.parent.name}/{path.name}")
        raw += [(item["path"], item)] if item else []
    found = {}
    for path, item in raw:
        found.setdefault(path, set()).add(item["check_id"])
    return found, [item for _, item in raw]


def test_the_pairs_run_in_ci():
    """A skipped pair proves nothing, so CI must have Semgrep."""
    assert INSTALLED or not os.environ.get("CI")


def test_every_code_rule_has_a_pair():
    assert set(PAIRED) == set(code_map.code_rules())
    assert {p.name for p in PAIRS.iterdir() if p.is_dir()} == set(PAIRED)
    for rule_id in PAIRED:
        assert code_map.ROOT / ROWS[rule_id]["fixtures"] == PAIRS / rule_id
        assert (PAIRS / rule_id / "bad.js").is_file() and (PAIRS / rule_id / "harmless.js").is_file()


@requires_semgrep
@pytest.mark.parametrize("rule_id", PAIRED)
def test_the_bad_example_matches(matches, rule_id):
    assert rule_id in matches[0].get(f"{rule_id}/bad.js", set())


@requires_semgrep
@pytest.mark.parametrize("rule_id", PAIRED)
def test_the_harmless_twin_does_what_the_register_says(matches, rule_id):
    hit = rule_id in matches[0].get(f"{rule_id}/harmless.js", set())
    assert ROWS[rule_id]["twin"] == ("matches" if hit else "quiet")


def test_one_pattern_with_a_matching_twin_is_a_note():
    for rule_id in PAIRED:
        row = ROWS[rule_id]
        if row["evidence"] == "pattern" and row["twin"] == "matches":
            assert row["strongest"] == "note", rule_id


@requires_semgrep
def test_semgrep_reports_no_code_line_when_it_is_not_signed_in(matches):
    # Semgrep's own findings carry a fingerprint; the text search in sast.py adds none.
    lines = {item["extra"]["lines"] for item in matches[1] if "fingerprint" in item["extra"]}
    assert lines == {"requires login"}
    assert sanitize_code_snippet(lines.pop()) is None


@requires_semgrep
def test_a_password_strength_meter_today(tmp_path):
    """A harmless meter that reads the field's value, in a package of two scripts."""
    rule_id = "credential.theft.password_extraction"
    result = _analyze(tmp_path / "meter", {
        "content.js": PAIRS / rule_id / "harmless-strength-meter.js",
        "page.js": PAIRS / "c2.exfiltration.dynamic_script_loading" / "harmless.js",
    })

    assert {i["check_id"] for items in result["sast_findings"].values() for i in items} == {rule_id}
    outcome = scan(javascript=result)
    assert outcome.areas == {"security": "block", "privacy": "none", "governance": "review"}


# The word searches that the matched code lines of a pair set off. A signed-in
# Semgrep would report these lines, and the searches would read them.
CODE_LINE_WORDS = {
    "banking.auto_transfer.silent_payment": ["protected_exfil"],
    "banking.cred_sniff.password_input_hooks": ["protected_credential", "protected_exfil"],
    "banking.exfil.generic_channels": ["protected_exfil"],
    "banking.ext.webrequest.redirect": ["protected_credential"],
    "banking.form_hijack.submit_intercept": ["protected_exfil"],
    "banking.mobserver.dynamic_dom_hook": ["protected_exfil"],
    "banking.net_sniff.override_fetch_xhr": ["protected_exfil"],
    "banking.third_party.external_api_calls": ["protected_exfil"],
    "c2.exfiltration.fetch_credentials_include": ["protected_credential", "protected_exfil"],
    "c2.exfiltration.image_steganography": ["protected_exfil"],
    "c2.exfiltration.periodic_beacon": ["protected_exfil"],
    "c2.exfiltration.url_and_userid": ["protected_exfil"],
    "c2.infrastructure.fallback_loop": ["protected_exfil"],
    "cookie.theft.chrome_cookies_api": ["protected_exfil"],
    "cookie.theft.cookie_exfiltration": ["protected_exfil"],
    "credential.theft.chrome_identity_api": ["protected_exfil"],
    "credential.theft.form_serialization": ["protected_exfil"],
    "credential.theft.keylogger": ["protected_exfil"],
    "credential.theft.password_extraction": ["protected_credential"],
    "flow.page_data.sent_to_network": ["protected_exfil"],
    "flow.password_field.typed_value_sent": ["protected_exfil"],
    "flow.password_value.sent_to_network": ["protected_credential", "protected_exfil"],
    "suspicious.random_domain_pattern": ["protected_exfil"],
    "tracking.persistent_user_id": ["protected_automation"],
}


@requires_semgrep
def test_the_words_in_each_matched_code_line(matches):
    found = {}
    for item in matches[1]:
        rule_id = item["check_id"]
        if rule_id not in PAIRED or Path(item["path"]).parent.name != rule_id:
            continue
        source = (PAIRS / rule_id / Path(item["path"]).name).read_text(encoding="utf-8")
        code = "\n".join(source.splitlines()[item["start"]["line"] - 1:item["end"]["line"]])
        words = code_map.text_words(code, item["extra"]["severity"])
        found.setdefault(rule_id, set()).update(words)
    assert {rule_id: sorted(words) for rule_id, words in found.items() if words} == CODE_LINE_WORDS
