"""Recognize and filter retired rules and provider data in archived reports."""

import re

_RETIRED_IDS = {
    "CWS_LIMITED_USE::R10", "ENTERPRISE_GOV_BASELINE::R8",
    "ENTERPRISE_GOV_BASELINE::R5",
    "CWS_LIMITED_USE::R7",
    "ENTERPRISE_GOV_BASELINE::R2",
    "ENTERPRISE_GOV_BASELINE::R1",
    "CWS_LIMITED_USE::R3",
    "ENTERPRISE_GOV_BASELINE::R9",
    "VT_MALWARE", "VIRUSTOTAL_HIT", "F_VIRUSTOTAL_CONSENSUS",
    "broad_access_with_vt_detection", "ENT_SEC_003", "ENTERPRISE_GOV_BASELINE::GUIDE_5",
}
# Ids of removed code rules (ADR 0008, §2.12). An id on this list is never used again.
RETIRED_CODE_RULES = frozenset({
    "banking.fake_overlay.zindex",
    "c2.exfiltration.dns_tunneling",
    "hijacking.url_redirect.webnavigation",
    "hijacking.dynamic_domain_mapping",
})
_RETIRED_NAMES = (
    "VirusTotal", "Antivirus scan", "Malware / Adware Detection", "Known Malware Detected",
    "Malware Scan", "Malware scan (VirusTotal)", "Malware Free",
)
# Match complete historical field names across snake case and camel case.
_RETIRED_FIELD = re.compile(
    r"virus[\s_.-]*total"
    r"(?:[\s_.-]*(?:analysis|findings|malicious[\s_.-]*count|threat[\s_.-]*level))?",
    re.IGNORECASE,
)
_RETIRED_CLAIM = re.compile(
    r"virus[\s_.-]*total|\bVT_MALWARE\b|\bantivirus (?:engines?|flags?|scan(?: results)?)\b|"
    r"\b(?:known malware (?:signature )?detected|malware/adware detected|malware free)\b",
    re.IGNORECASE,
)
_REPORT_COPY_FIELDS = {
    "executive_summary", "consumer_insights", "consumerInsights", "consumer_summary",
    "unified_summary", "layer_details", "layerDetails", "governance_report", "rule_results",
    "highlights", "scorecard", "impact_cards", "impact_analysis", "privacy_snapshot",
    "privacy_compliance", "raw", "summary", "error", "governance_error", "report_view_model",
}
_SOURCE_FIELDS = {"manifest", "metadata", "meta", "store_listing", "webstore_metadata"}
_SAST_FILE_MAPS = {"sast_findings", "sastFindings", "raw_findings"}
# A file in the package may have any name. Where a report names files, in the outer
# keys of a map, in a list or as a value, the names are kept as they are.
_FILE_MAPS = _SAST_FILE_MAPS | {
    "flow_findings", "file_entropy_map", "sast_summary_or_findings", "roles", "bundle_modules",
}
_FILE_LISTS = {
    "extracted_files", "unanalyzed_examples", "incomplete", "too_large",
    "suspected_obfuscation_files", "minified_files",
    "js", "css", "scripts", "resources", "web_accessible_resources",
}
_FILE_VALUES = {"file", "file_name", "file_path", "path"}


def mentions_retired_provider(text):
    return isinstance(text, str) and (
        _RETIRED_CLAIM.search(text) is not None or text.strip().lower() == "0 flags"
    )


def is_retired_code_rule(check_id):
    """Whether an id names a removed code rule. Semgrep may put a path before the id."""
    if not RETIRED_CODE_RULES or not isinstance(check_id, str):
        return False
    return any(check_id == rule or check_id.endswith("." + rule) for rule in RETIRED_CODE_RULES)


def _claimed_rule(text):
    """The rule id in a rulepack claim or finding id: `rulepack.<class>:<rule id>[#<hash>]`."""
    if not text.startswith("rulepack.") or ":" not in text:
        return text
    return text.split(":", 1)[1].split("#", 1)[0]


def _names_retired_code_rule(value):
    """Whether a saved code finding, or the evidence saved for one, is of a removed rule."""
    raw = value.get("raw_data")
    provenance = value.get("provenance")
    return (
        is_retired_code_rule(value.get("check_id"))
        or is_retired_code_rule(value.get("finding_type"))
        or (isinstance(raw, dict) and is_retired_code_rule(raw.get("check_id")))
        # "sast: <rule id> [SEVERITY]", from the evidence index.
        or (isinstance(provenance, str) and any(map(is_retired_code_rule, provenance.split())))
    )


def is_retired_evidence(value, *, named=False):
    if isinstance(value, str):
        return (
            _claimed_rule(value) in _RETIRED_IDS
            or value.startswith(("vt:detection:", "vt:malicious:", "vt:suspicious:"))
            or is_retired_code_rule(value)
        )
    if not isinstance(value, dict):
        return False
    return (
        any(is_retired_evidence(value.get(field)) for field in (
            "gate_id", "type", "rule_id", "factor_id", "citation_id", "evidence_id", "claim",
        ))
        or _names_retired_code_rule(value)
        or mentions_retired_provider(value.get("tool_name"))
        or (named and any(value.get(field) in _RETIRED_NAMES for field in ("name", "label")))
        or mentions_retired_provider(value.get("provenance"))
    )


def _names_files(key, child):
    """Whether a field is the name of a file, or a list of such names."""
    if isinstance(child, list):
        return key in _FILE_LISTS and all(isinstance(name, str) for name in child)
    return key in _FILE_VALUES and isinstance(child, str)


def strip_retired_provider(value, *, prose=False):
    """Strip retired evidence and generated claims from copies of stored reports."""
    if isinstance(value, dict):
        stripped = {}
        for key, child in value.items():
            if key in _FILE_MAPS and isinstance(child, dict):
                # Outer keys in these maps are file paths.
                claims = prose and key not in _SAST_FILE_MAPS
                stripped[key] = {
                    path: strip_retired_provider(held, prose=claims) for path, held in child.items()
                }
                continue
            if _names_files(key, child):
                stripped[key] = list(child) if isinstance(child, list) else child
                continue
            if (
                (isinstance(key, str) and _RETIRED_FIELD.fullmatch(key))
                or is_retired_evidence(key)
                or (isinstance(child, dict) and is_retired_evidence(child))
                or ((prose or key in _REPORT_COPY_FIELDS) and mentions_retired_provider(child))
            ):
                continue
            stripped[key] = strip_retired_provider(
                child, prose=(prose or key in _REPORT_COPY_FIELDS) and key not in _SOURCE_FIELDS
            )
        return stripped
    if isinstance(value, list):
        return [
            strip_retired_provider(child, prose=prose) for child in value
            if not is_retired_evidence(child, named=True)
            and not (prose and mentions_retired_provider(child))
        ]
    return value
