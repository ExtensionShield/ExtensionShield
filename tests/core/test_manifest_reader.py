"""The manifest summary keeps what the manifest says, key by key."""

import json

import pytest

from extension_shield.core.manifest_reader import read_manifest
from extension_shield.governance.host_reach import site_reach
from tests.rules.crafted_scan import scan

FIVE_KEYS = {
    "optional_host_permissions": ["https://*.site.example/*", "https://other.example/*"],
    "declarative_net_request": {
        "rule_resources": [
            {"id": "main", "enabled": True, "path": "rules/main.json"},
            {"id": "extra", "enabled": False, "path": "rules/extra.json"},
        ]
    },
    "chrome_settings_overrides": {
        "homepage": "https://start.example/",
        "search_provider": {
            "name": "Example Search",
            "keyword": "ex",
            "search_url": "https://search.example/?q={searchTerms}",
            "alternate_urls": ["https://search.example/alt?q={searchTerms}"],
            "encoding": "UTF-8",
            "is_default": True,
        },
        "startup_pages": ["https://start.example/first"],
    },
    "chrome_url_overrides": {"newtab": "newtab.html"},
    "sandbox": {"pages": ["frame.html"]},
}
ABSENT = {
    "optional_host_permissions": [],
    "declarative_net_request": None,
    "chrome_settings_overrides": None,
    "chrome_url_overrides": None,
    "sandbox": None,
}


def _read(root, manifest, messages=None):
    (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    if messages:
        folder = root / "_locales" / manifest["default_locale"]
        folder.mkdir(parents=True)
        entries = {name: {"message": text} for name, text in messages.items()}
        (folder / "messages.json").write_text(json.dumps(entries), encoding="utf-8")
    return read_manifest(str(root))


BASE = {"manifest_version": 3, "name": "Tool", "version": "1.0"}


def test_the_five_keys_are_kept_as_written(tmp_path):
    summary = _read(tmp_path, {**BASE, **FIVE_KEYS})
    assert {key: summary[key] for key in FIVE_KEYS} == FIVE_KEYS


def test_a_manifest_without_them_says_so(tmp_path):
    summary = _read(tmp_path, BASE)
    assert {key: summary[key] for key in ABSENT} == ABSENT


@pytest.mark.parametrize("value", [None, [], "text", 7, {"search_provider": ["not an object"], "homepage": 7}])
def test_a_value_of_another_shape_does_not_stop_the_reader(tmp_path, value):
    summary = _read(tmp_path, {**BASE, **{key: value for key in FIVE_KEYS}})
    assert summary["chrome_settings_overrides"] == value
    assert summary["sandbox"] == value


def test_placeholders_in_the_settings_are_filled_in(tmp_path):
    settings = {
        "homepage": "__MSG_home__",
        "search_provider": {
            "name": "name.__MSG_ending__",
            "search_url": "https://search.__MSG_ending__/?q={searchTerms}",
            "alternate_urls": ["https://two.__MSG_ending__/", "https://three.__MSG_unknown__/"],
            "is_default": True,
        },
        "startup_pages": ["https://start.__MSG_ending__/"],
    }
    summary = _read(
        tmp_path,
        {**BASE, "default_locale": "de", "chrome_settings_overrides": settings},
        {"home": "https://home.example/", "ending": "example"},
    )
    assert summary["chrome_settings_overrides"] == {
        "homepage": "https://home.example/",
        "search_provider": {
            "name": "name.example",
            "search_url": "https://search.example/?q={searchTerms}",
            "alternate_urls": ["https://two.example/", "https://three.__MSG_unknown__/"],
            "is_default": True,
        },
        "startup_pages": ["https://start.example/"],
    }


def test_host_reach_takes_in_optional_hosts(tmp_path):
    """The recorded answer to "does the manifest reach this site". No rule reads it."""
    summary = _read(tmp_path, {**BASE, **FIVE_KEYS})
    assert site_reach(summary, "other.example") == {
        "named_in": ["optional_host_permissions"], "covered_in": [],
    }


def test_the_five_keys_move_nothing_that_is_decided():
    with_keys, without = scan(FIVE_KEYS), scan(ABSENT)
    for part in ("verdict", "row", "areas", "signals", "matched", "conditions", "deciding"):
        assert getattr(with_keys, part) == getattr(without, part), part
    assert with_keys.bundle["decision"] == without.bundle["decision"]
    assert with_keys.bundle["signal_pack"]["permissions"] == without.bundle["signal_pack"]["permissions"]
