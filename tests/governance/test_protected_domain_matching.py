"""Protected-service rule: a listed domain must be the host, not a piece of one."""

import pytest

from extension_shield.governance.protected_services import (
    ECOSYSTEM_DOMAINS,
    PROTECTED_SERVICE_DOMAINS,
    detect,
    domains_in,
)
from extension_shield.governance.signal_pack import PermissionsSignalPack, SastSignalPack
from extension_shield.scoring.engine import ScoringEngine
from extension_shield.scoring.gates import HardGates
from tests.scoring.utils import make_min_signal_pack

PORTAL = "usvisascheduling.com"
PROCESSOR = "checkvisaslots.com"

REAL = [
    f"https://{PORTAL}/*",
    f"https://www.{PORTAL}/en-US/*",
    f"*://*.{PORTAL}/*",
    f"https://{PORTAL}:443/x",
    PORTAL,
    f"Atlas.{PORTAL.upper()}",
    f"fetch('https://www.{PORTAL}/api')",
    f'{{"matches": ["*://*.{PORTAL}/*"]}}',
]
LOOKALIKE = [
    f"https://not{PORTAL}/*",
    f"https://my-{PORTAL}/*",
    f"https://{PORTAL}.example.org/*",
    f"https://www.{PORTAL}.example.org/*",
    f"https://example.org/{PORTAL}/*",
    f"https://{PORTAL}@example.org/",
    f"https://{PORTAL}x.org/",
    "https://example.org/*",
    "",
]


def test_the_test_domains_are_on_the_lists():
    assert PORTAL in PROTECTED_SERVICE_DOMAINS
    assert PROCESSOR in ECOSYSTEM_DOMAINS


@pytest.mark.parametrize("text", REAL)
def test_real_host_and_subdomains_match(text):
    assert domains_in(text, PROTECTED_SERVICE_DOMAINS) == [PORTAL]


@pytest.mark.parametrize("text", LOOKALIKE)
def test_lookalikes_do_not_match(text):
    assert domains_in(text, PROTECTED_SERVICE_DOMAINS) == []


@pytest.mark.parametrize("value", [None, 5, ["x"], {}])
def test_non_text_is_no_match(value):
    assert domains_in(value, PROTECTED_SERVICE_DOMAINS) == []


def _pack_and_manifest(pattern, connect=None):
    manifest = {
        "manifest_version": 3,
        "name": "Slot helper",
        "version": "1.0",
        "description": "Helps with appointments",
        "permissions": ["storage", "scripting"],
        "host_permissions": [pattern],
        "content_scripts": [{"matches": [pattern], "js": ["content.js"]}],
    }
    if connect:
        manifest["externally_connectable"] = {"matches": [connect]}
    pack = make_min_signal_pack(scan_id="protected")
    pack.permissions = PermissionsSignalPack(
        api_permissions=["storage", "scripting"], host_permissions=[pattern]
    )
    return pack, manifest


def _tos_gate(pack, manifest):
    return HardGates().evaluate_tos_violation(
        pack.permissions, SastSignalPack(), pack.network, manifest
    )


def _tos_factor(pack, manifest):
    result = ScoringEngine().calculate_scores(pack, manifest)
    return next(f for f in result.governance_layer.factors if f.name == "ToSViolations")


def test_real_portal_is_still_blocked_everywhere():
    pack, manifest = _pack_and_manifest(f"https://www.{PORTAL}/*")
    gate = _tos_gate(pack, manifest)
    assert gate.triggered and gate.decision == "BLOCK"
    assert _tos_factor(pack, manifest).severity == 0.9
    detection = detect(pack, manifest)
    assert detection.protected_domain_hits == [PORTAL]
    assert detection.is_protected_service_automation


@pytest.mark.parametrize(
    "pattern",
    [f"https://not{PORTAL}/*", f"https://{PORTAL}.example.org/*", f"https://example.org/{PORTAL}/*"],
)
def test_lookalike_portal_is_not_blocked_anywhere(pattern):
    pack, manifest = _pack_and_manifest(pattern)
    assert _tos_gate(pack, manifest).triggered is False
    factor = _tos_factor(pack, manifest)
    assert factor.severity == 0
    assert "travel_docs_tos_automation_risk" not in factor.flags
    detection = detect(pack, manifest)
    assert detection.protected_domain is False
    assert detection.is_protected_service_automation is False


def test_processor_lookalike_is_not_a_third_party_processor():
    pack, manifest = _pack_and_manifest(
        f"https://www.{PORTAL}/*", connect=f"https://not{PROCESSOR}/*"
    )
    assert "travel_docs_third_party_processor_risk" not in _tos_factor(pack, manifest).flags
    assert detect(pack, manifest).ecosystem_hits == []
    real_pack, real_manifest = _pack_and_manifest(
        f"https://www.{PORTAL}/*", connect=f"https://api.{PROCESSOR}/*"
    )
    assert "travel_docs_third_party_processor_risk" in _tos_factor(real_pack, real_manifest).flags
    assert detect(real_pack, real_manifest).ecosystem_hits == [PROCESSOR]


def test_generic_azure_b2c_sign_in_is_not_a_protected_service():
    # b2clogin.com is the shared Azure AD B2C sign-in domain of many unrelated
    # products. Touching it alone says nothing about the visa portals.
    pack, manifest = _pack_and_manifest("https://contoso.b2clogin.com/*")
    assert _tos_gate(pack, manifest).triggered is False
    assert _tos_factor(pack, manifest).severity == 0
    detection = detect(pack, manifest)
    assert detection.protected_domain is False
    assert detection.is_protected_service_automation is False
