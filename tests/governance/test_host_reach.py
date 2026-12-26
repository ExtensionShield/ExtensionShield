"""One function says whether a manifest reaches a site, by name or by a wider pattern."""

import pytest

from extension_shield.governance.facts_builder import FactsBuilder
from extension_shield.governance.host_reach import pattern_reach, site_reach
from extension_shield.governance.protected_services import PROTECTED_SERVICE_DOMAINS

SITE = "google.com"

# Every pattern on Chrome's match-pattern page, with a host it does or does not match.
CHROME_EXAMPLES = [
    ("https://*/*", "example.com", "covered"),
    ("https://*/", "example.com", "covered"),
    ("https://*/foo*", "www.google.com", "covered"),
    ("https://*.google.com/foo*bar", "google.com", "named"),
    ("https://*.google.com/foo*bar", "docs.google.com", "covered"),
    ("https://*.google.com/foo*bar", "example.com", None),
    ("file:///foo*", "foo", None),
    ("http://127.0.0.1/*", "127.0.0.1", "named"),
    ("http://127.0.0.1/", "127.0.0.1", "named"),
    ("http://127.0.0.1/*", "localhost", None),
    ("http://localhost/*", "localhost", "named"),
    ("*://mail.google.com/", "google.com", "named"),
    ("*://mail.google.com/*", "mail.google.com", "named"),
    ("*://mail.google.com/*", "docs.google.com", None),
    ("<all_urls>", "example.com", "covered"),
]
NAMES_THE_SITE = [
    f"https://{SITE}/*",
    f"https://www.{SITE}/en/*",
    f"*://*.{SITE}/*",
    f"*://*.mail.{SITE}/*",
    f"http://{SITE}:8080/*",
    f"http://{SITE}:*/*",
    f"https://WWW.{SITE.upper()}/*",
    f"https://{SITE}./*",
    # Chrome turns each of these into the plain name.
    "https://\uff47\uff4f\uff4f\uff47\uff4c\uff45.com/*",
    "https://goo\u200bg\u2060le.com/*",
    "https://www.google\u3002com/*",
    "https://%67oogle%2Ecom/*",
    "*://*.%ef%bc%85%36%37oogle.com/*",
]
LOOKALIKES = [
    f"https://not{SITE}/*",
    f"https://my-{SITE}/*",
    f"*://*.not{SITE}/*",
    f"https://{SITE}.example.org/*",
    f"*://*.{SITE}.example.org/*",
    f"https://example.org/{SITE}/*",
    f"https://{SITE}@example.org/*",
    f"https://{SITE}x/*",
    "https://google.es/*",
    "https://g\u043eogle.com/*",
    f"https://example.org%2F.{SITE}/*",
]
# A pattern has a scheme and a path. A wildcard is the whole host, or first and before a dot.
NOT_A_PATTERN = [
    f"https://*{SITE}/*", "https://www.*.com/*", "https://google.*/*", "https://*../*",
    f"https://{SITE}", f"HTTPS://{SITE}/*", f"https://{SITE}:/*", "https:///*",
    f"https://{'a.' * 5000}{SITE}/*",
    SITE, "storage", "", None, 5, [f"https://{SITE}/*"], {},
]


@pytest.mark.parametrize("pattern, host, expected", CHROME_EXAMPLES)
def test_chrome_examples(pattern, host, expected):
    assert pattern_reach(pattern, host) == expected


@pytest.mark.parametrize("pattern", NAMES_THE_SITE)
def test_a_pattern_on_the_site_names_it(pattern):
    assert pattern_reach(pattern, SITE) == "named"


@pytest.mark.parametrize("pattern", LOOKALIKES + NOT_A_PATTERN)
def test_a_lookalike_or_no_pattern_does_not_reach_the_site(pattern):
    assert pattern_reach(pattern, SITE) is None


def test_a_wildcard_above_the_site_only_covers_it():
    assert pattern_reach("*://*.com/*", SITE) == "covered"
    assert pattern_reach("*://*.org/*", SITE) is None


@pytest.mark.parametrize(
    "key, manifest",
    [
        ("host_permissions", {"host_permissions": ["{}"]}),
        ("host_permissions", {"manifest_version": 2, "permissions": ["tabs", "{}"]}),
        ("optional_host_permissions", {"optional_host_permissions": ["{}"]}),
        ("optional_host_permissions", {"manifest_version": 2, "optional_permissions": ["{}"]}),
        ("content_scripts", {"content_scripts": [{"js": ["a.js"]}, {"matches": ["{}"]}]}),
        ("externally_connectable", {"externally_connectable": {"matches": ["{}"]}}),
    ],
)
def test_each_key_is_read_and_named(key, manifest):
    def reach(pattern):
        def fill(value):
            if isinstance(value, dict):
                return {k: fill(v) for k, v in value.items()}
            if isinstance(value, list):
                return [fill(v) for v in value]
            return pattern if value == "{}" else value

        return site_reach(fill(manifest), SITE)

    assert reach(f"https://*.{SITE}/*") == {"named_in": [key], "covered_in": []}
    assert reach("<all_urls>") == {"named_in": [], "covered_in": [key]}
    assert reach(f"https://{SITE}.example.org/*") == {"named_in": [], "covered_in": []}


def test_a_key_that_names_the_site_is_not_listed_as_covering_it():
    manifest = {
        "host_permissions": ["<all_urls>", f"https://{SITE}/*"],
        "content_scripts": [{"matches": ["<all_urls>"]}],
    }
    assert site_reach(manifest, SITE) == {
        "named_in": ["host_permissions"], "covered_in": ["content_scripts"],
    }


@pytest.mark.parametrize(
    "left_out, reached",
    [
        (f"*://*.{SITE}/*", False),
        ("<all_urls>", False),
        (f"*://*.{SITE}/private/*", True),
        (f"*://mail.{SITE}/*", True),
        (f"https://*.{SITE}/*", True),
        (f"*://*.not{SITE}/*", True),
    ],
)
def test_a_script_that_leaves_out_the_whole_site_does_not_reach_it(left_out, reached):
    manifest = {"content_scripts": [{"matches": ["*://*/*"], "exclude_matches": [left_out]}]}
    assert site_reach(manifest, SITE)["covered_in"] == (["content_scripts"] if reached else [])


@pytest.mark.parametrize("value", [None, 5, "x", ["x", 5, None, {}], {"matches": 5}, [{"matches": "x"}]])
def test_a_malformed_manifest_reaches_nothing(value):
    keys = (
        "host_permissions", "permissions", "optional_host_permissions", "optional_permissions",
        "content_scripts", "externally_connectable",
    )
    assert site_reach({key: value for key in keys}, SITE) == {"named_in": [], "covered_in": []}


def test_the_facts_hold_one_answer_for_each_protected_site():
    portal = PROTECTED_SERVICE_DOMAINS[0]

    def recorded(pattern):
        facts = FactsBuilder("scan").build({
            "manifest_version": 3, "name": "Tool", "version": "1.0", "host_permissions": [pattern],
        })
        return facts.model_dump(mode="json")["host_reach"]

    reached = recorded(f"https://*.{portal}/*")
    assert [answer["site"] for answer in reached] == list(PROTECTED_SERVICE_DOMAINS)
    assert reached[0] == {"site": portal, "named_in": ["host_permissions"], "covered_in": []}
    assert not any(answer["named_in"] or answer["covered_in"] for answer in reached[1:])
    lookalike = recorded(f"https://not{portal}/*")
    assert not any(answer["named_in"] or answer["covered_in"] for answer in lookalike)
