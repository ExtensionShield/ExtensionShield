"""What is noted about the request rules a package ships and the settings it changes."""

import json

import pytest

from extension_shield.core import package_notes as notes_module
from extension_shield.core.package_notes import (
    HOMEPAGE_CHANGED,
    NEW_TAB_CHANGED,
    NOT_READ,
    REDIRECT_TO_ADDRESS,
    REDIRECT_TO_OWN_FILE,
    SEARCH_CHANGED,
    SECURITY_HEADER_REMOVED,
    START_PAGE_CHANGED,
    SECURITY_HEADERS,
    package_notes,
)
from extension_shield.workflow import nodes
from tests.rules.crafted_scan import scan

BLOCK = {"id": 1, "action": {"type": "block"}, "condition": {"urlFilter": "||ads.example^"}}


def _redirect(target, number=1):
    return {"id": number, "action": {"type": "redirect", "redirect": target}, "condition": {}}


def _headers(changes, side="responseHeaders", number=1):
    return {"id": number, "action": {"type": "modifyHeaders", side: changes}, "condition": {}}


def _removed(*names):
    return [{"header": name, "operation": "remove"} for name in names]


def _manifest(*names, enabled=True):
    resources = [{"id": str(n), "enabled": enabled, "path": name} for n, name in enumerate(names)]
    return {"declarative_net_request": {"rule_resources": resources}}


def _write(root, files):
    for name, content in files.items():
        path = root / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content if isinstance(content, bytes) else json.dumps(content).encode())


def _noted(root, files, manifest=None):
    """The notes by rule id, for a package of these rule files."""
    _write(root, files)
    found = package_notes(str(root), manifest or _manifest(*files))
    assert [note["rule_id"] for note in found] == sorted({note["rule_id"] for note in found})
    return {note["rule_id"]: (note["count"], note["examples"]) for note in found}


@pytest.mark.parametrize("target, to", [
    ({"url": "https://other.example/"}, "https://other.example/"),
    ({"regexSubstitution": "https://\\1.other.example/"}, "https://\\1.other.example/"),
    ({"transform": {"host": "other.example"}}, '{"host": "other.example"}'),
    ({"transform": {"host": "other.example", "path": "/"}}, '{"host": "other.example", "path": "/"}'),
])
def test_a_redirect_to_an_address_is_noted(tmp_path, target, to):
    assert _noted(tmp_path, {"rules.json": [BLOCK, _redirect(target, 7)]}) == {
        REDIRECT_TO_ADDRESS: (1, [{"file": "rules.json", "enabled": True, "rule": 7, "to": to}]),
    }


@pytest.mark.parametrize("target", [
    {"transform": {"queryTransform": {"removeParams": ["utm_source"]}}},
    {"transform": {"query": "?lang=en"}},
    {"transform": {"scheme": "https"}},
    {"transform": {"path": "/print"}},
    {"url": "data:text/javascript,"},
    {"url": "DATA:image/gif;base64,R0lGODlhAQABAAAAACw="},
    {"regexSubstitution": "data:text/plain,\\1"},
])
def test_a_redirect_that_names_no_other_host_is_not_noted(tmp_path, target):
    """Drops a tracking parameter, sets the language, asks over HTTPS, opens the print page,
    or gives an empty answer."""
    assert not _noted(tmp_path, {"rules.json": [_redirect(target)]})


def test_a_redirect_to_a_file_of_the_extension_is_noted_apart(tmp_path):
    rules = [_redirect({"extensionPath": "/empty.js"}, 3), _redirect({"url": "https://a.example/"}, 4)]
    noted = _noted(tmp_path, {"rules.json": rules})
    assert set(noted) == {REDIRECT_TO_OWN_FILE, REDIRECT_TO_ADDRESS}
    assert noted[REDIRECT_TO_OWN_FILE][1][0]["to"] == "/empty.js"


@pytest.mark.parametrize("name", sorted(SECURITY_HEADERS))
def test_a_removed_security_header_is_noted(tmp_path, name):
    noted = _noted(tmp_path, {"rules.json": [_headers(_removed("server", name.title()), number=9)]})
    assert noted == {
        SECURITY_HEADER_REMOVED: (
            1, [{"file": "rules.json", "enabled": True, "rule": 9, "headers": name}],
        ),
    }


def test_a_rule_that_removes_two_headers_is_one_note(tmp_path):
    rules = [_headers(_removed("X-Frame-Options", "Content-Security-Policy"))]
    count, examples = _noted(tmp_path, {"rules.json": rules})[SECURITY_HEADER_REMOVED]
    assert (count, examples[0]["headers"]) == (1, "content-security-policy, x-frame-options")


@pytest.mark.parametrize("rule", [
    BLOCK,
    {"id": 1, "action": {"type": "allow"}},
    {"id": 1, "action": {"type": "allowAllRequests"}},
    {"id": 1, "action": {"type": "upgradeScheme"}},
    _headers(_removed("cookie"), side="requestHeaders"),
    _headers(_removed("set-cookie", "access-control-allow-origin")),
    _headers([{"header": "x-frame-options", "operation": "set", "value": "DENY"}]),
    _redirect({}),
    _redirect("https://other.example/"),
    _headers("content-security-policy"),
    _headers(["content-security-policy", None, {"operation": "remove"}]),
    {"id": 1, "action": "redirect"},
    {"id": 1},
    "rule",
    None,
])
def test_any_other_rule_is_not_noted(tmp_path, rule):
    assert not _noted(tmp_path, {"rules.json": [rule]})


def test_every_named_file_is_read_and_says_if_it_is_enabled(tmp_path):
    files = {"a.json": [_redirect({"url": "https://a.example/"})],
             "rules/b.json": [_redirect({"url": "https://b.example/"})],
             "not_named.json": [_redirect({"url": "https://c.example/"})]}
    manifest = {"declarative_net_request": {"rule_resources": [
        {"id": "a", "enabled": True, "path": "a.json"},
        {"id": "b", "enabled": False, "path": "/rules/b.json"},
        {"id": "a again", "enabled": False, "path": "a.json"},
    ]}}
    count, examples = _noted(tmp_path, files, manifest)[REDIRECT_TO_ADDRESS]
    assert count == 2
    assert [(e["file"], e["enabled"], e["to"]) for e in examples] == [
        ("a.json", True, "https://a.example/"), ("/rules/b.json", False, "https://b.example/"),
    ]


@pytest.mark.parametrize("content, reason", [
    (b"", "broken"),
    (b"[{]", "broken"),
    (b"\xff\xfe[]", "broken"),
    (b"[" * 200_000, "broken"),
    ({"rules": []}, "not a list of rules"),
])
def test_a_file_that_holds_no_rules_is_noted_as_not_read(tmp_path, content, reason):
    good = [_redirect({"url": "https://a.example/"})]
    noted = _noted(tmp_path, {"bad.json": content, "good.json": good})
    assert noted[NOT_READ] == (1, [{"file": "bad.json", "reason": reason}])
    assert noted[REDIRECT_TO_ADDRESS][0] == 1


@pytest.mark.parametrize("name, reason", [
    ("absent.json", "missing"),
    ("", "missing"),
    ("folder", "missing"),
    ("../outside.json", "outside the package"),
    ("folder/../../outside.json", "outside the package"),
    ("//etc/hosts", "outside the package"),
    ("link.json", "outside the package"),
    ("a\0b.json", "broken"),
    ("x" * 5000, "broken"),
])
def test_only_files_inside_the_package_are_read(tmp_path, name, reason):
    _write(tmp_path, {"outside.json": [_redirect({"url": "https://a.example/"})]})
    package = tmp_path / "package"
    (package / "folder").mkdir(parents=True)
    (package / "link.json").symlink_to(tmp_path / "outside.json")
    noted = _noted(package, {}, _manifest(name))
    assert set(noted) == {NOT_READ}
    assert noted[NOT_READ][1][0]["reason"] == reason


def test_a_byte_order_mark_does_not_stop_the_reader(tmp_path):
    content = b"\xef\xbb\xbf" + json.dumps([_redirect({"url": "https://a.example/"})]).encode()
    assert set(_noted(tmp_path, {"rules.json": content})) == {REDIRECT_TO_ADDRESS}


def test_a_file_over_the_limit_is_not_read(tmp_path, monkeypatch):
    rules = [_redirect({"url": "https://a.example/"})]
    size = len(json.dumps(rules))
    monkeypatch.setattr(notes_module, "MAX_RULE_FILE_BYTES", size)
    noted = _noted(tmp_path, {"small.json": rules, "big.json": rules + [BLOCK]})
    assert noted[REDIRECT_TO_ADDRESS][0] == 1
    assert noted[NOT_READ] == (1, [{"file": "big.json", "reason": "too big"}])


def test_all_files_together_have_a_limit(tmp_path, monkeypatch):
    rules = [_redirect({"url": "https://a.example/"})]
    monkeypatch.setattr(notes_module, "MAX_RULE_BYTES", 2 * len(json.dumps(rules)))
    noted = _noted(tmp_path, {f"{n}.json": rules for n in range(3)})
    assert noted[REDIRECT_TO_ADDRESS][0] == 2
    assert noted[NOT_READ] == (1, [{"file": "2.json", "reason": "too big"}])


def test_files_after_the_hundredth_are_not_read(tmp_path):
    names = [f"{n}.json" for n in range(103)]
    count, examples = _noted(tmp_path, {name: [] for name in names})[NOT_READ]
    assert count == 3
    assert examples == [{"file": name, "reason": "too many files"} for name in names[100:]]


def test_a_note_keeps_the_full_count_and_twenty_short_examples(tmp_path):
    rules = [_redirect({"url": f"https://a.example/{n}?" + "x\0\ud800" * 500}, n) for n in range(45)]
    count, examples = _noted(tmp_path, {"rules.json": rules})[REDIRECT_TO_ADDRESS]
    assert (count, len(examples)) == (45, 20)
    assert [example["rule"] for example in examples] == list(range(20))
    assert all(len(example["to"]) <= 200 and example["to"].isprintable() for example in examples)


@pytest.mark.parametrize("number", [2**400, 1.5, "7", [1], {"a": 1}, None, True])
def test_a_rule_number_of_another_kind_can_be_stored(tmp_path, number):
    rule = _redirect({"url": "https://a.example/"}, number)
    kept = _noted(tmp_path, {"rules.json": [rule]})[REDIRECT_TO_ADDRESS][1][0]["rule"]
    assert kept is number or len(kept) <= 200


@pytest.mark.parametrize("declared", [
    None, [], "text", 7, {}, {"rule_resources": None}, {"rule_resources": {"path": "a.json"}},
    {"rule_resources": ["a.json", None, {}, {"path": 7}]},
])
def test_a_manifest_that_names_no_file_has_no_note(tmp_path, declared):
    assert not _noted(tmp_path, {"a.json": b"["}, {"declarative_net_request": declared})


SEARCH = {"name": "Example Search", "is_default": True, "search_url": "https://s.example/?q={searchTerms}"}


def test_each_changed_setting_is_noted(tmp_path):
    manifest = {
        "chrome_settings_overrides": {
            "homepage": "https://home.example/",
            "search_provider": SEARCH,
            "startup_pages": ["https://start.example/"],
        },
        "chrome_url_overrides": {"newtab": "newtab.html"},
    }
    assert _noted(tmp_path, {}, manifest) == {
        HOMEPAGE_CHANGED: (1, [{"to": "https://home.example/"}]),
        NEW_TAB_CHANGED: (1, [{"to": "newtab.html"}]),
        SEARCH_CHANGED: (1, [{"name": "Example Search", "to": "https://s.example/?q={searchTerms}"}]),
        START_PAGE_CHANGED: (1, [{"to": "https://start.example/"}]),
    }


def test_many_start_pages_keep_the_full_count_and_twenty_examples(tmp_path):
    pages = [f"https://start.example/{n}" for n in range(30)]
    noted = _noted(tmp_path, {}, {"chrome_settings_overrides": {"startup_pages": pages}})
    assert noted == {START_PAGE_CHANGED: (30, [{"to": page} for page in pages[:20]])}


@pytest.mark.parametrize("manifest", [
    {},
    {"homepage_url": "https://tool.example/", "options_page": "start.html"},
    {"chrome_settings_overrides": {"search_provider": {**SEARCH, "is_default": False}}},
    {"chrome_settings_overrides": {"homepage": "", "startup_pages": []}},
    {"chrome_url_overrides": {"bookmarks": "bookmarks.html", "history": "history.html"}},
    {"chrome_settings_overrides": None, "chrome_url_overrides": None},
    {"chrome_settings_overrides": "text", "chrome_url_overrides": ["newtab"]},
    {"chrome_settings_overrides": {"search_provider": "text", "startup_pages": "text"}},
])
def test_a_manifest_that_changes_none_of_the_four_has_no_note(tmp_path, manifest):
    assert not _noted(tmp_path, {}, manifest or {"name": "Tool"})


def _read_by_the_manifest_step(root):
    manifest = {"manifest_version": 3, "name": "Tool", "version": "1.0", **_manifest("rules.json")}
    _write(root, {"manifest.json": manifest, "rules.json": [_redirect({"url": "https://a.example/"})]})
    return nodes.manifest_parser_node({"extension_dir": str(root)})


def test_the_notes_are_stored_with_the_facts_and_move_nothing(tmp_path):
    read = _read_by_the_manifest_step(tmp_path).update
    noted = scan(read["manifest_data"], package_notes=read["package_notes"])
    plain = scan(read["manifest_data"], package_notes=[])
    assert noted.bundle["facts"]["package_notes"] == read["package_notes"] != []
    for part in ("verdict", "row", "areas", "signals", "matched", "conditions", "deciding"):
        assert getattr(noted, part) == getattr(plain, part), part


def test_a_failing_reader_does_not_stop_the_scan(tmp_path, monkeypatch):
    def fail(*_args):
        raise RuntimeError("reader failed")

    monkeypatch.setattr(nodes, "package_notes", fail)
    step = _read_by_the_manifest_step(tmp_path)
    assert step.goto == nodes.EXTENSION_ANALYZER_NODE
    assert step.update["manifest_data"]["name"] == "Tool"
    assert step.update["package_notes"] is None
