"""Hard-gate ownership guardrails, kept from the score's double-count tests.

The weighted score and its factors were removed in phase 7.6. Their tests went
with them; the gate behaviour they also pinned stays here, unchanged: the ToS
gate warns on a bare prohibited permission and blocks an aggravated one,
PURPOSE_MISMATCH blocks on direct remote-code evidence, SENSITIVE_EXFIL warns
and can never block, and no reputation gate exists, so reputation alone never
blocks.
"""

from extension_shield.governance.signal_pack import (
    NetworkSignalPack,
    PermissionsSignalPack,
    SastSignalPack,
    WebstoreStatsSignalPack,
)
from extension_shield.scoring.gates import HardGates
from extension_shield.scoring.models import Decision
from tests.scoring.decide_pack import decide_pack
from tests.scoring.utils import make_min_signal_pack, make_sast_finding

MV3_MANIFEST = {"name": "Test Extension", "description": "a tool", "manifest_version": 3}
REPUTATION_FACTORS = {"Webstore", "ChromeStats", "Maintenance"}


def test_tos_gate_warns_on_a_bare_prohibited_permission():
    bare = PermissionsSignalPack(api_permissions=["debugger"], total_permissions=1)
    gate = HardGates().evaluate_tos_violation(
        bare, SastSignalPack(), NetworkSignalPack(enabled=False, confidence=0.0), MV3_MANIFEST
    )
    assert gate.triggered is True
    assert gate.decision == "WARN"
    assert "debugger" in gate.details.get("prohibited_present", [])


def test_tos_gate_blocks_an_aggravated_prohibited_permission():
    perms = PermissionsSignalPack(api_permissions=["nativeMessaging"], total_permissions=1)
    manifest = {**MV3_MANIFEST, "externally_connectable": {"matches": ["<all_urls>"]}}
    gate = HardGates().evaluate_tos_violation(
        perms, SastSignalPack(), NetworkSignalPack(enabled=False, confidence=0.0), manifest
    )
    assert gate.triggered is True
    assert gate.decision == "BLOCK"


def _remote_code_sast_pack():
    """A SAST finding classified as remote-code loading (concrete PURPOSE_MISMATCH
    BLOCK evidence), on a non-benign, non-offline manifest with no broad-host — so
    the Consistency factor's indirect aggregate trigger cannot fire."""
    pack = make_min_signal_pack()
    pack.sast = SastSignalPack(
        deduped_findings=[
            make_sast_finding(
                # Behavior suffix `dynamic_script_loading` is in gates._PM_REMOTE_CODE
                # -> classified as remote-code, a standalone-concrete BLOCK reason.
                check_id="custom.remote.dynamic_script_loading",
                file_path="src/loader.js",
                line_number=42,
                severity="MEDIUM",
                message="loads a script element from a remote URL",
                code_snippet="const s=document.createElement('script');s.src=cfg.remote;document.head.appendChild(s)",
            )
        ],
        files_scanned=5,
        confidence=0.9,
    )
    # A plain sensitive perm, no broad host — unrelated to the SAST classification.
    pack.permissions = PermissionsSignalPack(api_permissions=["storage"], total_permissions=1)
    return pack


def test_purpose_mismatch_gate_blocks_on_direct_remote_code():
    pack = _remote_code_sast_pack()
    manifest = {
        "name": "Data Sync Pro",
        "description": "syncs your data across devices",
        "manifest_version": 3,
    }
    gate = HardGates().evaluate_purpose_mismatch(manifest, pack.sast, pack.permissions)
    assert gate.triggered is True
    assert gate.decision == "BLOCK"
    assert "dynamic_script_loading" in gate.details.get("remote_code", [])


def test_sensitive_exfil_gate_warns_from_permissions_and_disclosure():
    perms = PermissionsSignalPack(api_permissions=["cookies", "webRequest"], total_permissions=2)
    webstore = WebstoreStatsSignalPack(has_privacy_policy=False)
    gate = HardGates().evaluate_sensitive_exfil(perms, SastSignalPack(), webstore)
    assert gate.triggered is True
    assert gate.decision == "WARN"
    assert gate.details.get("risk_factors", 0) >= 2


def test_sensitive_exfil_gate_is_structurally_warn_only():
    """Invariant: SENSITIVE_EXFIL can never BLOCK — it is a capability/disclosure
    WARNING by design (its decision is the literal "WARN", gates.py ~1205).

    Iterate "worst case" inputs (every sensitive permission + broad-host/network +
    no privacy policy + SAST network-pattern findings) and assert the gate
    decision is never BLOCK. Locks the WARN-only structure against a future edit
    that adds a BLOCK path.
    """
    all_sensitive = [
        "cookies", "webRequest", "webRequestBlocking", "history",
        "browsingData", "clipboardRead", "tabs",
    ]
    network_sast = SastSignalPack(
        deduped_findings=[
            make_sast_finding(check_id="net.fetch.external_api",
                              message="fetch() to a third-party api", severity="HIGH"),
            make_sast_finding(check_id="net.ws.websocket_connection",
                              message="opens a websocket to send data", severity="HIGH"),
        ],
        files_scanned=5,
        confidence=0.9,
    )
    perm_cases = [
        PermissionsSignalPack(
            api_permissions=all_sensitive, host_permissions=["<all_urls>"],
            has_broad_host_access=True, total_permissions=len(all_sensitive),
        ),
        PermissionsSignalPack(api_permissions=all_sensitive, total_permissions=len(all_sensitive)),
    ]
    sast_cases = [network_sast, SastSignalPack()]

    for perms in perm_cases:
        for sast in sast_cases:
            gate = HardGates().evaluate_sensitive_exfil(
                perms, sast, WebstoreStatsSignalPack(has_privacy_policy=False)
            )
            assert gate.decision != "BLOCK", (
                "SENSITIVE_EXFIL is structurally WARN-only; it must never BLOCK"
            )


def test_no_reputation_hard_gate_exists():
    assert set(HardGates.GATES) == {
        "CRITICAL_SAST", "TOS_VIOLATION", "PURPOSE_MISMATCH", "SENSITIVE_EXFIL",
    }
    for rep in REPUTATION_FACTORS:
        assert rep not in HardGates.GATES


def test_reputation_only_bad_extension_never_blocks_end_to_end():
    pack = make_min_signal_pack()
    pack.sast = SastSignalPack(files_scanned=5)
    pack.network = NetworkSignalPack(enabled=True, confidence=0.7)
    pack.webstore_stats = WebstoreStatsSignalPack(
        has_privacy_policy=True, rating_avg=1.0, installs=10, last_updated="January 1, 2020"
    )
    assert decide_pack(pack, manifest=MV3_MANIFEST).decision != Decision.BLOCK
