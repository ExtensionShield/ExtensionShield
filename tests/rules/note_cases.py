"""A harmful example and a harmless twin for each rule on trial.

Each side is a package: what its manifest adds, and its files. ADR 0008, §2.6: a
pair records what the rule does today. Names and addresses are made up.
"""

import json


def request_rules(*rules, content=None):
    """A package that ships these request rules, or a rule file with this content."""
    resources = [{"id": "main", "enabled": True, "path": "rules.json"}]
    return {
        "manifest": {"declarative_net_request": {"rule_resources": resources}},
        "files": {"rules.json": content if content is not None else json.dumps(rules)},
    }


def rule(action, address, *kinds):
    return {"id": 1, "action": action, "condition": {"urlFilter": address, "resourceTypes": list(kinds)}}


def redirect(address, kind, **target):
    return rule({"type": "redirect", "redirect": target}, address, kind)


def without_header(side, header, address, *kinds):
    changes = [{"header": header, "operation": "remove"}]
    return rule({"type": "modifyHeaders", side: changes}, address, *kinds)


EMPTY_SCRIPT_FOR_A_TRACKER = redirect("||tracker.example^", "script", extensionPath="/empty.js")
BLOCKED_AD = rule({"type": "block"}, "||ads.example^", "script", "image")

NOTES = {
    "request_rules.redirect_to_address": (
        # Sends visits to a shop through a partner link. / Gives a tracker's script an empty answer.
        request_rules(redirect("||shop.example^", "main_frame", url="https://partner.example/?to=shop")),
        request_rules(EMPTY_SCRIPT_FOR_A_TRACKER),
    ),
    "request_rules.redirect_to_own_file": (
        # Puts its own page in place of a sign-in page. / Gives a tracker's script an empty answer.
        request_rules(redirect("||bank.example/login", "main_frame", extensionPath="/login.html")),
        request_rules(EMPTY_SCRIPT_FOR_A_TRACKER),
    ),
    "request_rules.security_header_removed": (
        # Takes the script policy off every page. / Blocks an ad and sends a tracker no cookies.
        request_rules(without_header("responseHeaders", "Content-Security-Policy", "*", "main_frame")),
        request_rules(
            BLOCKED_AD, without_header("requestHeaders", "cookie", "||tracker.example^", "image")
        ),
    ),
    "request_rules.not_read": (
        # A rule file that breaks off in the middle. / The whole file.
        request_rules(content=json.dumps([BLOCKED_AD])[:-20]),
        request_rules(BLOCKED_AD),
    ),
}
