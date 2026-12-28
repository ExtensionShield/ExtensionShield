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


def declares(**manifest):
    """A package that only adds these lines to its manifest."""
    return {"manifest": manifest, "files": {}}


def searches(address, *, default):
    provider = {"name": "Example Search", "keyword": "ex", "search_url": address, "is_default": default}
    return declares(chrome_settings_overrides={"search_provider": provider})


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
    "settings.search_changed": (
        # Sends every search to its own address. / Adds a search that starts with a keyword.
        searches("https://search.example/?q={searchTerms}", default=True),
        searches("https://docs.example/?q={searchTerms}", default=False),
    ),
    "settings.homepage_changed": (
        # Puts its own address behind the home button. / Links the developer's website.
        declares(chrome_settings_overrides={"homepage": "https://portal.example/"}),
        declares(homepage_url="https://tool.example/"),
    ),
    "settings.start_page_changed": (
        # Opens its own address whenever Chrome starts. / Has a start page among its options.
        declares(chrome_settings_overrides={"startup_pages": ["https://portal.example/"]}),
        declares(options_page="start.html"),
    ),
    "settings.new_tab_changed": (
        # A PDF tool that takes over the new tab page. / A bookmark manager.
        declares(name="PDF tool", chrome_url_overrides={"newtab": "newtab.html"}),
        declares(name="Bookmarks", chrome_url_overrides={"bookmarks": "bookmarks.html"}),
    ),
}
