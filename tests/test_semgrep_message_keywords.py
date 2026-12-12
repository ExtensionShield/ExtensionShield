"""The governance detectors read the words in a Semgrep finding's message.

signal_extractor matches keywords in the rule id and message to raise
ENDPOINT_FOUND and DATAFLOW_TRACE, so rewording a message can change a
decision. This table pins which keyword groups each rule's id plus message
hits. Rewording a message is fine as long as this test still passes.
"""

from pathlib import Path

import yaml

from extension_shield.core.analyzers import sast

RULES = Path(sast.__file__).resolve().parents[2] / "config" / "custom_semgrep_rules.yaml"

KEYWORDS = {
    "endpoint": ["endpoint", "fetch", "xhr", "ajax", "http", "api", "external", "remote", "url", "network"],
    "dataflow": ["exfil", "dataflow", "data-flow", "leak", "steal", "send", "transmit", "upload", "transfer", "harvest"],
    "pack_endpoint": ["endpoint", "fetch", "external", "api", "http"],
    "pack_dataflow": ["exfil", "leak", "send", "transmit", "dataflow"],
}

EXPECTED = {
    "banking.auto_transfer.silent_payment": ('dataflow',),
    "banking.cred_sniff.password_input_hooks": (),
    "banking.csp.disable_or_weaken": (),
    "banking.exfil.generic_channels": ('dataflow', 'endpoint', 'pack_dataflow', 'pack_endpoint'),
    "banking.ext.webrequest.redirect": (),
    "banking.fake_overlay.zindex": (),
    "banking.form_hijack.submit_intercept": ('dataflow', 'pack_dataflow'),
    "banking.mobserver.dynamic_dom_hook": ('dataflow', 'endpoint', 'pack_dataflow'),
    "banking.net_sniff.override_fetch_xhr": ('endpoint', 'pack_endpoint'),
    "banking.obfuscation.eval_newfunc": (),
    "banking.third_party.external_api_calls": ('endpoint', 'pack_endpoint'),
    "c2.exfiltration.base64_encoded_data": ('dataflow', 'endpoint', 'pack_dataflow'),
    "c2.exfiltration.chrome_runtime_external": ('dataflow', 'endpoint', 'pack_dataflow', 'pack_endpoint'),
    "c2.exfiltration.decoded_code_execution": ('dataflow', 'pack_dataflow'),
    "c2.exfiltration.dns_tunneling": ('dataflow', 'pack_dataflow'),
    "c2.exfiltration.dynamic_script_loading": ('dataflow', 'endpoint', 'pack_dataflow', 'pack_endpoint'),
    "c2.exfiltration.fetch_credentials_include": ('dataflow', 'endpoint', 'pack_dataflow', 'pack_endpoint'),
    "c2.exfiltration.image_steganography": ('dataflow', 'endpoint', 'pack_dataflow'),
    "c2.exfiltration.periodic_beacon": ('dataflow', 'endpoint', 'pack_dataflow'),
    "c2.exfiltration.script_src_unresolved": ('dataflow', 'pack_dataflow'),
    "c2.exfiltration.url_and_userid": ('dataflow', 'endpoint', 'pack_dataflow', 'pack_endpoint'),
    "c2.exfiltration.websocket_connection": ('dataflow', 'endpoint', 'pack_dataflow', 'pack_endpoint'),
    "c2.infrastructure.fallback_loop": (),
    "c2.infrastructure.server_list": (),
    "cookie.theft.chrome_cookies_api": ('endpoint', 'pack_endpoint'),
    "cookie.theft.cookie_exfiltration": ('dataflow', 'endpoint', 'pack_dataflow', 'pack_endpoint'),
    "cookie.theft.document_cookie_access": (),
    "cookie.theft.indexeddb_storage": (),
    "credential.theft.chrome_identity_api": ('endpoint', 'pack_endpoint'),
    "credential.theft.clipboard_hijack": (),
    "credential.theft.form_serialization": ('dataflow', 'endpoint', 'pack_dataflow'),
    "credential.theft.keylogger": ('dataflow', 'endpoint', 'pack_dataflow', 'pack_endpoint'),
    "credential.theft.password_extraction": ('dataflow',),
    "credential.theft.storage_access": (),
    "hijacking.dynamic_domain_mapping": ('endpoint',),
    "hijacking.url_redirect.webnavigation": ('endpoint',),
    "suspicious.random_domain_pattern": (),
    "tracking.persistent_user_id": (),
}


def _groups(text):
    text = text.lower()
    return tuple(sorted(k for k, words in KEYWORDS.items() if any(w in text for w in words)))


def test_each_rule_message_hits_the_same_keyword_groups():
    rules = {r["id"]: r["message"] for r in yaml.safe_load(RULES.read_text())["rules"]}
    assert set(rules) == set(EXPECTED)
    for rule_id, message in rules.items():
        assert _groups(f"{rule_id} {message}") == EXPECTED[rule_id], rule_id


def test_the_fallback_third_party_message_is_an_endpoint_not_a_data_flow(tmp_path):
    script = tmp_path / "a.js"
    script.write_text("fetch('https://api.example.com/v1/items')\n")
    finding = sast.JavaScriptAnalyzer._scan_file_for_third_party_api(str(script), str(tmp_path))
    assert finding is not None
    message = finding["extra"]["message"]
    assert "external domain" in message.lower()
    assert _groups(f"banking.third_party.external_api_calls {message}") == (
        "endpoint",
        "pack_endpoint",
    )
