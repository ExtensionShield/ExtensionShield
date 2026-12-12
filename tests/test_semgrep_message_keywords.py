"""The governance code reads the words in a Semgrep finding's message.

signal_extractor, context_builder, scoring/gates, the impact and privacy
analyzers and governance/protected_services all match keywords or patterns
in a finding's rule id and message, so rewording a message can change a
signal or a decision. EXPECTED pins what each rule's id plus message matched
with the original rule text. Rewording a message is fine as long as this
test still passes.
"""

import re
from pathlib import Path

import yaml

from extension_shield.core.analyzers import sast
from extension_shield.governance import protected_services as ps
from extension_shield.scoring import gates

RULES = Path(sast.__file__).resolve().parents[2] / "config" / "custom_semgrep_rules.yaml"

# signal_extractor.py and context_builder.py
KEYWORDS = {
    "endpoint": ["endpoint", "fetch", "xhr", "ajax", "http", "api", "external", "remote", "url", "network"],
    "dataflow": ["exfil", "dataflow", "data-flow", "leak", "steal", "send", "transmit", "upload", "transfer", "harvest"],
    "pack_endpoint": ["endpoint", "fetch", "external", "api", "http"],
    "pack_dataflow": ["exfil", "leak", "send", "transmit", "dataflow"],
}
# scoring/gates.py, travel-docs network check
GATE_NETWORK = [re.compile(p, re.IGNORECASE) for p in
                [r"fetch", r"xhr", r"ajax", r"http", r"websocket", r"sendbeacon", r"external.*api", r"third.?party"]]
GATE_RESTRICTED = [p for patterns in gates.RESTRICTED_PERM_EVIDENCE_PATTERNS.values() for p in patterns]
GATE_TRAVEL = [re.compile(p, re.IGNORECASE) for p in gates.GateConfig().travel_docs_automation_code_patterns]
PROTECTED = {
    "screenshot": ps._SCREENSHOT_RX,
    "xhr": ps._XHR_RX,
    "credential": ps._CREDENTIAL_RX,
    "exfil": ps._EXFIL_RX,
    "sabotage": ps._SABOTAGE_RX,
}


def _matches(rule_id, message, category=""):
    text = f"{rule_id} {message}"
    low, rid, msg = text.lower(), rule_id.lower(), message.lower()
    hits = [k for k, words in KEYWORDS.items() if any(w in low for w in words)]
    if "external" in msg:
        hits.append("context_external")
    if any(p.search(rid) or p.search(msg) for p in GATE_NETWORK):
        hits.append("gate_network")
    hits += [f"gate_restricted_{i}" for i, p in enumerate(GATE_RESTRICTED) if p.search(text)]
    hits += [f"gate_travel_{i}" for i, p in enumerate(GATE_TRAVEL) if p.search(low)]
    networkish = "third_party" in rid or "external_api" in rid or "third-party" in category or "external domains" in msg
    if networkish:
        hits.append("impact_network")
    if networkish or "third-party api" in msg:
        hits.append("privacy_network")
    for name, patterns in PROTECTED.items():
        hits += [f"protected_{name}_{i}" for i, p in enumerate(patterns) if p.search(text)]
    hits += [f"protected_identity_{k}" for k in ps.IDENTITY_KEYWORDS if k in low]
    return tuple(sorted(hits))


EXPECTED = {
    "banking.auto_transfer.silent_payment": ('dataflow',),
    "banking.cred_sniff.password_input_hooks": ('protected_credential_3', 'protected_credential_5'),
    "banking.csp.disable_or_weaken": (),
    "banking.exfil.generic_channels": ('dataflow', 'endpoint', 'gate_network', 'pack_dataflow', 'pack_endpoint', 'protected_exfil_1'),
    "banking.ext.webrequest.redirect": (),
    "banking.fake_overlay.zindex": (),
    "banking.form_hijack.submit_intercept": ('dataflow', 'pack_dataflow', 'protected_credential_5'),
    "banking.mobserver.dynamic_dom_hook": ('dataflow', 'endpoint', 'pack_dataflow'),
    "banking.net_sniff.override_fetch_xhr": ('endpoint', 'gate_network', 'pack_endpoint'),
    "banking.obfuscation.eval_newfunc": (),
    "banking.third_party.external_api_calls": ('context_external', 'endpoint', 'gate_network', 'impact_network', 'pack_endpoint', 'privacy_network'),
    "c2.exfiltration.base64_encoded_data": ('dataflow', 'endpoint', 'pack_dataflow'),
    "c2.exfiltration.chrome_runtime_external": ('context_external', 'dataflow', 'endpoint', 'pack_dataflow', 'pack_endpoint'),
    "c2.exfiltration.decoded_code_execution": ('dataflow', 'pack_dataflow'),
    "c2.exfiltration.dns_tunneling": ('dataflow', 'pack_dataflow'),
    "c2.exfiltration.dynamic_script_loading": ('context_external', 'dataflow', 'endpoint', 'pack_dataflow', 'pack_endpoint'),
    "c2.exfiltration.fetch_credentials_include": ('dataflow', 'endpoint', 'gate_network', 'pack_dataflow', 'pack_endpoint', 'protected_credential_5', 'protected_exfil_0'),
    "c2.exfiltration.image_steganography": ('dataflow', 'endpoint', 'pack_dataflow'),
    "c2.exfiltration.periodic_beacon": ('dataflow', 'endpoint', 'pack_dataflow'),
    "c2.exfiltration.script_src_unresolved": ('dataflow', 'pack_dataflow'),
    "c2.exfiltration.url_and_userid": ('context_external', 'dataflow', 'endpoint', 'pack_dataflow', 'pack_endpoint'),
    "c2.exfiltration.websocket_connection": ('context_external', 'dataflow', 'endpoint', 'gate_network', 'pack_dataflow', 'pack_endpoint'),
    "c2.infrastructure.fallback_loop": (),
    "c2.infrastructure.server_list": (),
    "cookie.theft.chrome_cookies_api": ('endpoint', 'pack_endpoint'),
    "cookie.theft.cookie_exfiltration": ('context_external', 'dataflow', 'endpoint', 'pack_dataflow', 'pack_endpoint'),
    "cookie.theft.document_cookie_access": (),
    "cookie.theft.indexeddb_storage": (),
    "credential.theft.chrome_identity_api": ('endpoint', 'pack_endpoint', 'protected_credential_5'),
    "credential.theft.clipboard_hijack": ('protected_credential_3', 'protected_credential_5'),
    "credential.theft.form_serialization": ('dataflow', 'endpoint', 'pack_dataflow', 'protected_credential_5'),
    "credential.theft.keylogger": ('context_external', 'dataflow', 'endpoint', 'pack_dataflow', 'pack_endpoint', 'protected_credential_5'),
    "credential.theft.password_extraction": ('dataflow', 'protected_credential_3', 'protected_credential_5'),
    "credential.theft.storage_access": ('protected_credential_5',),
    "hijacking.dynamic_domain_mapping": ('endpoint',),
    "hijacking.url_redirect.webnavigation": ('endpoint',),
    "suspicious.random_domain_pattern": (),
    "tracking.persistent_user_id": (),
}

# What the old fallback message ("Third-party API call detected, extension
# communicating with external domains via fetch: ...") matched.
FALLBACK_EXPECTED = ('context_external', 'endpoint', 'gate_network', 'impact_network', 'pack_endpoint', 'privacy_network', 'protected_exfil_0')


def test_each_rule_message_matches_what_the_original_matched():
    rules = yaml.safe_load(RULES.read_text())["rules"]
    assert {r["id"] for r in rules} == set(EXPECTED)
    for rule in rules:
        category = (rule.get("metadata") or {}).get("category", "")
        assert _matches(rule["id"], rule["message"], category) == EXPECTED[rule["id"]], rule["id"]


def test_the_fallback_third_party_message_matches_what_the_original_matched(tmp_path):
    script = tmp_path / "a.js"
    script.write_text("fetch('https://api.example.com/v1/items')\n")
    finding = sast.JavaScriptAnalyzer._scan_file_for_third_party_api(str(script), str(tmp_path))
    assert finding is not None
    message = finding["extra"]["message"]
    category = finding["extra"]["metadata"]["category"]
    assert _matches(finding["check_id"], message, category) == FALLBACK_EXPECTED
