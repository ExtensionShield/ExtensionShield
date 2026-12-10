"""Calibration regression tests for the PURPOSE_MISMATCH hard gate.

Bug fixed: the gate regex-matched credential/login/password keywords against the
SAST rule id / message / placeholder snippet and hard-BLOCKed at >=2 matches, so
benign behaviors (chrome.identity, hotkey keydown, first-party credentialed
fetch) produced false BLOCK verdicts. The gate is now behavior-based: BLOCK
requires concrete, corroborated dangerous behavior.
"""

import pytest

from extension_shield.governance.signal_pack import (
    PermissionsSignalPack,
    SastFindingNormalized,
    SastSignalPack,
)
from extension_shield.scoring.gates import HardGates


def _finding(check_id, severity="ERROR", message="", snippet="requires login"):
    return SastFindingNormalized(
        check_id=check_id, file_path="bg.js", line_number=1,
        severity=severity, message=message, code_snippet=snippet,
    )


def _pm(check_ids, api_permissions=None, name="Tool", description="A helper", broad=False):
    gates = HardGates()
    sast = SastSignalPack(
        deduped_findings=[_finding(c) for c in check_ids],
        files_scanned=1, confidence=0.9,
    )
    perms = PermissionsSignalPack(
        api_permissions=api_permissions or [],
        has_broad_host_access=broad,
    )
    return gates.evaluate_purpose_mismatch(
        {"name": name, "description": description}, sast, perms
    )


# --- benign-compatible behaviors must NOT hard-block --------------------------

def test_chrome_identity_getprofileuserinfo_does_not_block():
    r = _pm(["src.extension_shield.config.credential.theft.chrome_identity_api"])
    assert r.decision != "BLOCK"          # Page Marker case
    assert r.decision == "WARN"


def test_hotkey_keydown_handler_does_not_block():
    # keylogger rule fires on a keydown/hotkey handler; without exfil it's REVIEW.
    r = _pm([
        "src.extension_shield.config.credential.theft.keylogger",
        "src.extension_shield.config.c2.exfiltration.chrome_runtime_external",
    ])
    assert r.decision != "BLOCK"          # Bulk Image Downloader case
    assert r.decision == "WARN"


def test_first_party_credentialed_fetch_does_not_block():
    r = _pm([
        "src.extension_shield.config.banking.third_party.external_api_calls",
        "src.extension_shield.config.c2.exfiltration.fetch_credentials_include",
    ])
    assert r.decision != "BLOCK"          # BookSeeker case
    assert r.decision == "WARN"


def test_scary_rule_names_alone_do_not_block():
    # Rule ids literally contain "credential"/"password"/"login" but the specific
    # behaviors are benign-compatible -> must not BLOCK from the names alone.
    r = _pm([
        "src.extension_shield.config.credential.theft.chrome_identity_api",
        "src.extension_shield.config.credential.theft.storage_access",
        "src.extension_shield.config.cookie.theft.document_cookie_access",
    ])
    assert r.decision != "BLOCK"


# --- concrete corroborated dangerous behavior MUST still hard-block -----------

def test_secret_read_plus_exfil_blocks():
    r = _pm([
        "src.extension_shield.config.credential.theft.password_extraction",
        "src.extension_shield.config.c2.exfiltration.periodic_beacon",
    ])
    assert r.decision == "BLOCK"
    assert any("external servers" in x for x in r.reasons)


def test_key_capture_plus_exfil_blocks():
    r = _pm([
        "src.extension_shield.config.credential.theft.keylogger",
        "src.extension_shield.config.c2.exfiltration.periodic_beacon",
    ])
    assert r.decision == "BLOCK"


@pytest.mark.parametrize("not_a_send", ["image_steganography", "base64_encoded_data"])
@pytest.mark.parametrize("read", ["credential.theft.keylogger", "credential.theft.form_serialization"])
def test_an_encoder_or_canvas_read_is_not_a_send(read, not_a_send):
    """A key listener next to a QR code drawn on a canvas sends nothing."""
    r = _pm([
        f"src.extension_shield.config.{read}",
        f"src.extension_shield.config.c2.exfiltration.{not_a_send}",
    ])
    assert r.decision == "WARN"


def test_a_read_next_to_an_encoder_still_pairs_with_a_real_send():
    r = _pm([
        "src.extension_shield.config.credential.theft.keylogger",
        "src.extension_shield.config.c2.exfiltration.base64_encoded_data",
        "src.extension_shield.config.c2.exfiltration.fetch_credentials_include",
    ])
    assert r.decision == "BLOCK"


def test_remote_code_loading_blocks():
    r = _pm(["src.extension_shield.config.c2.exfiltration.dynamic_script_loading"])
    assert r.decision == "BLOCK"          # Indian Visa case (also has secret+exfil)


def _pm_findings(findings, api_permissions=None, name="Tool", description="A helper", broad=False):
    gates = HardGates()
    sast = SastSignalPack(deduped_findings=findings, files_scanned=1, confidence=0.9)
    perms = PermissionsSignalPack(api_permissions=api_permissions or [], has_broad_host_access=broad)
    return gates.evaluate_purpose_mismatch(
        {"name": name, "description": description}, sast, perms
    )


def test_standalone_weak_line1_placeholder_does_not_block():
    # Evidence-quality guard: a standalone-dangerous rule that matched at line 1 in
    # a minified file with a placeholder snippet ("requires login") and no
    # corroboration is a weak match -> REVIEW, not BLOCK (Save to Pinterest case).
    r = _pm(["src.extension_shield.config.credential.theft.clipboard_hijack"])
    assert r.decision == "WARN"
    r2 = _pm(["src.extension_shield.config.cookie.theft.cookie_exfiltration"])
    assert r2.decision == "WARN"


def test_standalone_high_quality_evidence_blocks():
    # Real file/line evidence (line > 1, non-placeholder snippet) still BLOCKs.
    hq = SastFindingNormalized(
        check_id="src.extension_shield.config.credential.theft.clipboard_hijack",
        file_path="content.js", line_number=42, severity="ERROR",
        message="Reads clipboard and replaces wallet address",
        code_snippet="navigator.clipboard.readText().then(t=>replaceAddr(t))",
    )
    r = _pm_findings([hq])
    assert r.decision == "BLOCK"


def test_standalone_weak_but_corroborated_by_suspicious_domain_blocks():
    # A weak standalone match corroborated by a concrete suspicious external
    # destination still BLOCKs.
    r = _pm([
        "src.extension_shield.config.cookie.theft.cookie_exfiltration",
        "src.extension_shield.config.c2.communication.random_domain_pattern",
    ])
    assert r.decision == "BLOCK"


# --- clean extension stays ALLOW ---------------------------------------------

def test_no_findings_allows():
    r = _pm([])
    assert r.decision == "ALLOW"
    assert r.triggered is False


# --- first-party vs suspicious external credentialed send --------------------

def test_first_party_credentialed_fetch_alone_reviews_not_blocks():
    r = _pm(["src.extension_shield.config.c2.exfiltration.fetch_credentials_include"])
    assert r.decision == "WARN"


def test_secret_read_plus_credentialed_send_blocks():
    # Reads credential values AND has a credentialed send channel -> the fetch is
    # the exfiltration vector -> BLOCK (even though the fetch alone is benign).
    r = _pm([
        "src.extension_shield.config.credential.theft.password_extraction",
        "src.extension_shield.config.c2.exfiltration.fetch_credentials_include",
    ])
    assert r.decision == "BLOCK"


def test_secret_read_plus_suspicious_domain_blocks():
    r = _pm([
        "src.extension_shield.config.credential.theft.password_extraction",
        "src.extension_shield.config.suspicious.random_domain_pattern",
    ])
    assert r.decision == "BLOCK"


def test_suspicious_domain_alone_reviews():
    r = _pm(["src.extension_shield.config.suspicious.random_domain_pattern"])
    assert r.decision == "WARN"


# --- placeholder snippet must never be surfaced as evidence ------------------

def test_sanitize_snippet_drops_placeholder_keeps_real_code():
    from extension_shield.governance.signal_pack import sanitize_code_snippet
    # Fake / non-code placeholders -> dropped.
    assert sanitize_code_snippet("requires login") is None
    assert sanitize_code_snippet("   ") is None
    assert sanitize_code_snippet("n/a") is None
    # Real matched code (has code punctuation) -> preserved, with line context intact.
    assert sanitize_code_snippet("chrome.identity.getProfileUserInfo(cb)") == \
        "chrome.identity.getProfileUserInfo(cb)"
    assert sanitize_code_snippet("document.addEventListener('keydown', fn)") is not None


def test_placeholder_snippet_dropped_by_adapter():
    from extension_shield.governance.tool_adapters import SastAdapter
    a = SastAdapter()
    assert a._truncate_snippet("requires login") is None
    assert a._truncate_snippet("chrome.identity.getProfileUserInfo(cb)") is not None


def test_decode_then_run_blocks_with_its_own_reason():
    r = _pm(["src.extension_shield.config.c2.exfiltration.decoded_code_execution"])
    assert r.decision == "BLOCK"
    assert r.reasons == ["Decodes hidden text and runs it as code"]


def test_unresolved_script_src_does_not_block():
    r = _pm(["src.extension_shield.config.c2.exfiltration.script_src_unresolved"])
    assert r.decision != "BLOCK"


# --- a read and a send pair up only in the same file ---------------------------

def _pm_in_files(pairs):
    """pairs: [(check_id, file_path)]"""
    sast = SastSignalPack(
        deduped_findings=[
            SastFindingNormalized(
                check_id=c, file_path=f, line_number=5, severity="WARNING",
                message="", code_snippet="x",
            )
            for c, f in pairs
        ],
        files_scanned=2, confidence=0.9,
    )
    return HardGates().evaluate_purpose_mismatch(
        {"name": "Tool", "description": "A helper"}, sast, PermissionsSignalPack()
    )


KEY = "src.extension_shield.config.credential.theft.keylogger"
FORM = "src.extension_shield.config.credential.theft.form_serialization"
BEACON = "src.extension_shield.config.c2.exfiltration.periodic_beacon"


def test_key_listener_and_send_in_different_files_is_review():
    r = _pm_in_files([(KEY, "ui/popup-escape.js"), (BEACON, "scan/core.js")])
    assert r.decision == "WARN"
    assert any("whether the two are connected" in x for x in r.reasons)


def test_key_listener_and_send_in_the_same_file_blocks():
    r = _pm_in_files([(KEY, "content.js"), (BEACON, "content.js")])
    assert r.decision == "BLOCK"
    assert "Captures keystrokes and transmits them externally" in r.reasons


def test_form_read_and_send_in_different_files_is_review():
    r = _pm_in_files([(FORM, "forms.js"), (BEACON, "telemetry.js")])
    assert r.decision == "WARN"


def test_form_read_and_send_in_the_same_file_blocks():
    r = _pm_in_files([(FORM, "content.js"), (BEACON, "content.js")])
    assert r.decision == "BLOCK"


def test_a_finding_with_no_file_still_pairs():
    r = _pm_in_files([(FORM, ""), (BEACON, "telemetry.js")])
    assert r.decision == "BLOCK"


# --- in one file, a read and a send pair up only when close together -----------

def _pm_at(pairs):
    """pairs: [(check_id, file_path, spans)]"""
    sast = SastSignalPack(
        deduped_findings=[
            SastFindingNormalized(
                check_id=c, file_path=f, line_number=1, severity="WARNING",
                message="", code_snippet="x", spans=spans,
            )
            for c, f, spans in pairs
        ],
        files_scanned=1, confidence=0.9,
    )
    return HardGates().evaluate_purpose_mismatch(
        {"name": "Tool", "description": "A helper"}, sast, PermissionsSignalPack()
    )


def test_key_listener_far_from_the_send_in_one_bundle_is_review():
    r = _pm_at([(KEY, "bundle.js", [[100, 180]]), (BEACON, "bundle.js", [[900_000, 900_200]])])
    assert r.decision == "WARN"
    assert any("not in the same part of the code" in x for x in r.reasons)


def test_key_listener_next_to_the_send_blocks():
    r = _pm_at([(KEY, "bundle.js", [[100, 180]]), (BEACON, "bundle.js", [[400, 520]])])
    assert r.decision == "BLOCK"


def test_send_inside_the_listener_blocks():
    r = _pm_at([(KEY, "bundle.js", [[100, 5000]]), (BEACON, "bundle.js", [[3000, 3100]])])
    assert r.decision == "BLOCK"


def test_any_close_pair_among_several_matches_blocks():
    r = _pm_at([
        (KEY, "bundle.js", [[100, 180], [700_000, 700_090]]),
        (BEACON, "bundle.js", [[300_000, 300_100], [700_500, 700_600]]),
    ])
    assert r.decision == "BLOCK"


def test_form_read_far_from_the_send_is_review():
    r = _pm_at([(FORM, "content.js", [[10, 90]]), (BEACON, "content.js", [[50_000, 50_100]])])
    assert r.decision == "WARN"


def test_finding_without_a_position_still_pairs():
    r = _pm_at([(FORM, "content.js", None), (BEACON, "content.js", [[50_000, 50_100]])])
    assert r.decision == "BLOCK"
