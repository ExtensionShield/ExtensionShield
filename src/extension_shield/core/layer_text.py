"""
Per-section report text (Security, Privacy, Governance) from the decision table.

Each section is worded from its assessment (level and coverage) and its graded
findings, never from a score. Used directly as the deterministic text, and as
the facts the AI section text is written from.
"""

from typing import Any, Dict, List, Optional

from extension_shield.llm.validators import summary_contradicts_verdict

DIMENSIONS = ("security", "privacy", "governance")
LEVELS = ("none", "note", "concern", "violation")
COVERAGES = ("complete", "partial", "none")

MAX_KEY_POINTS = 4
MAX_WHAT_TO_WATCH = 3

# Plain-English text for each decision-table claim. Capability wording: a static
# indicator says what the code could do, not what it did.
CLAIM_TEXT = {
    "critical_code_pattern": "Code matches a pattern known to be dangerous.",
    "credential_interception_pattern": "Code matches a pattern used to intercept logins.",
    "external_code": "Has code that could load or decode code from outside the extension package.",
    "secret_read": "Has code that could read stored secrets such as passwords or tokens.",
    "key_capture": "Has code that could record what you type.",
    "network_send": "Has code that could send data to outside servers.",
    "unusual_domain": "Has an unusual web address built into its code.",
    "malicious_behavior_pattern": "Code matches a named malicious behavior pattern.",
    "sensitive_common_capability": "Uses a sensitive capability that many extensions also use.",
    "capability_exceeds_purpose": "Asks for more access than its stated purpose needs.",
    "restricted_permission": "Requests a permission the Chrome Web Store restricts.",
    "open_external_connect": "Lets any website talk to the extension.",
    "restricted_capability_code": "Has code that uses a store-restricted permission.",
    "protected_service_access": "Can access protected government visa sites.",
    "protected_service_capability": "Can inject code, capture data or call partner servers on protected sites.",
    "protected_service_code": "Has code that automates protected sites or calls partner servers.",
    "sensitive_permission": "Requests a permission that reaches sensitive data.",
    "network_permission": "Requests a permission to watch or change network traffic.",
    "network_code_pattern": "Has code that could expose data externally.",
    "no_privacy_policy": "No privacy policy was found.",
    "secret_sent_out": "Code that reads secrets and code that sends data are in the same file.",
    "keystrokes_sent_out": "Code that records typing and code that sends data are in the same file.",
    "malicious_behavior_confirmed": "Its code matches a known malicious behavior pattern.",
    "privileged_bridge": "A store-restricted permission can be reached from any website.",
    "restricted_capability_in_use": "Its code uses a store-restricted permission.",
    "protected_service_automation": "Can automate protected government visa sites.",
    "undisclosed_data_exposure": (
        "Could expose sensitive data externally, and its data handling isn't clearly disclosed."
    ),
    "unclassified_code_finding.error": "A code check found a high-severity issue.",
    "unclassified_code_finding.warning": "A code check found a minor issue.",
}
RULEPACK_TEXT = {
    "block": "Matches a policy rule that blocks installation.",
    "review": "Matches a policy rule that needs review.",
    "advisory": "Matches an advisory policy note.",
}

_SECTION_NAME = {"security": "security", "privacy": "privacy", "governance": "governance"}
_ONE_LINER = {
    "none": "No {name} findings in the checks performed.",
    "note": "Only minor {name} notes; nothing that needs review.",
    "concern": "{Name} findings that need review before you install it.",
    "violation": "A serious {name} finding.",
}
_WATCH = {
    "violation": "Do not install it until this finding is resolved.",
    "concern": "Review these findings before you install it.",
}
_PARTIAL = "Some files or checks were not analyzed, so issues could be missed."
_NOT_CHECKED = "The {name} checks could not be completed for this report."
_UPDATES = "Watch for updates that add new permissions or site access."
_NO_ASSESSMENT = "The {name} findings are listed in the report below."

# Permissions worth naming when a section has no finding, as facts about the request.
_SECTION_PERMISSIONS = {
    "security": {
        "webRequestBlocking": "can change network requests",
        "proxy": "can change proxy settings",
        "debugger": "can debug pages and extensions",
        "management": "can manage other extensions",
        "nativeMessaging": "can talk to desktop apps",
        "downloads": "can access downloads",
    },
    "privacy": {
        "cookies": "can read site cookies",
        "history": "can read browsing history",
        "bookmarks": "can read bookmarks",
        "tabs": "can see your open tabs",
        "clipboardRead": "can read the clipboard",
        "geolocation": "can access your location",
    },
    "governance": {},
}


def claim_text(claim_id: Any) -> Optional[str]:
    """The plain-English line for a finding's claim, or None for an unknown claim."""
    if not isinstance(claim_id, str):
        return None
    if claim_id.startswith("rulepack."):
        rule_class = claim_id.split(":", 1)[0].split(".", 1)[1]
        return RULEPACK_TEXT.get(rule_class)
    return CLAIM_TEXT.get(claim_id)


def _assessment_by_dimension(assessments: Any) -> Dict[str, Dict[str, str]]:
    out: Dict[str, Dict[str, str]] = {}
    for entry in assessments or []:
        if (
            isinstance(entry, dict)
            and entry.get("dimension") in DIMENSIONS
            and entry.get("level") in LEVELS
            and entry.get("coverage") in COVERAGES
        ):
            out.setdefault(
                entry["dimension"], {"level": entry["level"], "coverage": entry["coverage"]}
            )
    return out


def section_facts(context: Optional[Dict[str, Any]]) -> Optional[Dict[str, Dict[str, Any]]]:
    """Per section: its assessment and its findings, worst first, as plain text.

    None unless every section has an assessment (the table decided this verdict).
    """
    if not isinstance(context, dict):
        return None
    by_dimension = _assessment_by_dimension(context.get("assessments"))
    if set(by_dimension) != set(DIMENSIONS):
        return None
    sections: Dict[str, Dict[str, Any]] = {
        d: {**by_dimension[d], "findings": []} for d in DIMENSIONS
    }
    for finding in context.get("findings") or []:
        if not isinstance(finding, dict) or finding.get("dimension") not in DIMENSIONS:
            continue
        text = claim_text(finding.get("claim"))
        if text and finding.get("level") in LEVELS[1:]:
            sections[finding["dimension"]]["findings"].append(
                {"claim": finding["claim"], "level": finding["level"], "text": text}
            )
    for section in sections.values():
        section["findings"].sort(key=lambda f: -LEVELS.index(f["level"]))
    return sections


def permission_facts(dimension: str, manifest: Any) -> List[str]:
    perms = manifest.get("permissions") if isinstance(manifest, dict) else None
    if not isinstance(perms, list):
        return []
    known = _SECTION_PERMISSIONS[dimension]
    return [f"It {known[p]}." for p in perms if isinstance(p, str) and p in known][:2]


def layer_details_from_assessments(
    sections: Dict[str, Dict[str, Any]], manifest: Any = None
) -> Dict[str, Dict[str, Any]]:
    """The deterministic section texts for the assessments in ``sections``."""
    details = {}
    for dimension in DIMENSIONS:
        section = sections[dimension]
        level, coverage = section["level"], section["coverage"]
        name = _SECTION_NAME[dimension]
        if coverage == "none":
            one_liner = _NOT_CHECKED.format(name=name)
        else:
            one_liner = _ONE_LINER[level].format(name=name, Name=name.capitalize())

        key_points: List[str] = []
        for finding in section["findings"]:
            if finding["text"] not in key_points:
                key_points.append(finding["text"])
        if not key_points:
            key_points = permission_facts(dimension, manifest)

        what_to_watch = []
        if level in _WATCH:
            what_to_watch.append(_WATCH[level])
        if coverage != "complete":
            what_to_watch.append(_PARTIAL)
        what_to_watch.append(_UPDATES)

        details[dimension] = {
            "one_liner": one_liner,
            "key_points": key_points[:MAX_KEY_POINTS],
            "what_to_watch": what_to_watch[:MAX_WHAT_TO_WATCH],
        }
    return details


def layer_details_without_assessments(manifest: Any = None) -> Dict[str, Dict[str, Any]]:
    """Section texts when the served decision carries no assessments.

    That is an organization's own decision, whose findings may disagree with
    it. The text states facts about the request only: no level, no score.
    """
    return {
        dimension: {
            "one_liner": _NO_ASSESSMENT.format(name=_SECTION_NAME[dimension]),
            "key_points": permission_facts(dimension, manifest),
            "what_to_watch": [_UPDATES],
        }
        for dimension in DIMENSIONS
    }


def tone_contradictions(text: Any, level: str) -> List[str]:
    """Words in a section's text that contradict its assessment level.

    A section with no finding above a note reads like an ALLOW; a concern or a
    violation reads like a review or a block.
    """
    as_verdict = "ALLOW" if level in ("none", "note") else "NEEDS_REVIEW"
    return summary_contradicts_verdict(text, as_verdict)
