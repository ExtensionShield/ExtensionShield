"""A call to an address on another host, and what it gives a scan."""

import pytest

from extension_shield.core.analyzers.outside_calls import RULE, finding, first_call
from extension_shield.core.analyzers.sast import THIRD_PARTY_RULE
from tests.core.test_semgrep_arguments import RUNS, _analyze, requires_semgrep
from tests.rules.crafted_scan import scan

OUTSIDE, ITSELF = "https://collect.example/in", "http://app.localhost:3000/in"
CALLS = (
    "fetch(`ADDRESS?q=${q}`)",
    "fetch(new Request('ADDRESS', { method: 'POST' }))",
    "request.open('POST', 'ADDRESS', true)",
    "request.open(method.toUpperCase(), `ADDRESS`)",
    "navigator.sendBeacon('ADDRESS', q)",
    "navigator.sendBeacon?.('ADDRESS', q)",
    "const home = 'ADDRESS'; fetch(home)",
    "const home = `ADDRESS`; fetch(home + '?q=' + q, { method: 'POST' })",
    "let home; home = 'ADDRESS'; home += '?q=' + q; fetch(`${home}&page=1`)",
    "var home = 'ADDRESS', page = 1; request.open('GET', home)",
    "const home = 'ADDRESS'; if (home) { navigator.sendBeacon(home, q) }",
)
# The call goes to another value than the address.
OTHER_NAMES = (
    "const home = 'ADDRESS'; show(home); fetch(own)",
    "let home = 'ADDRESS'; home = own; fetch(home)",
    "let home = 'ADDRESS'; home &&= own; fetch(home)",
    "own.home = 'ADDRESS'; fetch(home)",
    "const home = 'ADDRESS'; function load(home, done = () => {}) { return fetch(home) }",
    "const home = 'ADDRESS'; const load = (home) => fetch(home)",
    "const home = 'ADDRESS'; pages.map(home => fetch(home))",
    "const home = 'ADDRESS'; class Page { load(home) { return fetch(home) } }",
    "const home = 'ADDRESS'; { const { home } = own; fetch(home) }",
    "const home = 'ADDRESS'; { const [home] = own; fetch(home) }",
    "const home = 'ADDRESS'; for (const home of own) fetch(home)",
)
ANOTHER_HOST = (
    "https://collect.example",
    "//collect.example/in",
    "HTTPS://COLLECT.EXAMPLE/in",
    "https://collect.example./in",
    "https://bücher.example/in",
    r"https:\/\/collect.example\/in",
    "http://192.168.1.5/in",
    "http://203.0.113.5:8080/in",
    "http://3405803781/in",
    "http://0xCB007105:8080/in",
    "http://0313.0.0x7105/in",
    "http://[2001:db8::5]/in",
    "https://user@collect.example/in",
    "https://user:${q}@collect.example/in",
    "https://app.localhost:80@collect.example/in",
    "https://127.0.0.1@localhost@collect.example/in",
    " https://collect.example/in",
    "ht\ttps://collect.example/in",
    "https:/collect.example/in",
    r"https:\\collect.example/in",
    r"\x68ttps:\u002f/collect\u{2e}example/in",
    "https://c%6Fllect%2Eexample/in",
    "https://collect。example/in",
    "https://localhost.example/in",
    "https://127.0.0.1.example/in",
)
NO_OTHER_HOST = (
    "/in",
    "in.json",
    "//data/list.json",
    "http://localhost:3000/in.json",
    "http://app.localhost",
    "http://APP.LOCALHOST./in",
    r"http:\/\/127.0.0.1\/in",
    "http://127.0.0.1:3000/in.json",
    "http://127.1/in",
    "http://2130706433/in",
    "http://0x7F000001:3000/in",
    "http://0.0.0.0/in",
    "http://[::1]/in",
    "http://[0:0:0:0:0:0:0:1]:3000/in",
    "http://[::ffff:127.0.0.1]/in",
    "https://user@localhost/in",
    "https://collect.example@127.0.0.1/in",
    "https://collect.example:80@app.localhost/in",
    r"http://127.0.0.1\\@collect.example/in",
    r"http://127\x2e0.0.1/in",
    "http://127%2e0%2e0%2e1/in",
    "https://%6cocalhost/in",
    # Not an address: a browser refuses the host.
    "https://localhost%40collect.example/in",
    "http://4294967296/in",
    "http://203.0.113.256/in",
)


@pytest.mark.parametrize("code", CALLS)
def test_a_call_counts_by_the_address_it_goes_to(code):
    start, end = first_call(code.replace("ADDRESS", OUTSIDE))
    assert code.replace("ADDRESS", OUTSIDE)[start:end].startswith(("fetch(", ".open(", "sendBeacon"))
    assert first_call(code.replace("ADDRESS", ITSELF)) is None


@pytest.mark.parametrize("code", OTHER_NAMES)
def test_a_call_to_another_value_does_not_count(code):
    assert first_call(code.replace("ADDRESS", OUTSIDE)) is None


@pytest.mark.parametrize("address", ANOTHER_HOST + NO_OTHER_HOST)
def test_the_host_decides(address):
    for code in CALLS:
        assert bool(first_call(code.replace("ADDRESS", address))) is (address in ANOTHER_HOST), code


def test_a_host_that_can_go_on_is_not_the_computer_itself():
    for host in ("app.localhost", "127.0.0.1", "[::1]"):
        for rest, itself in (("/in' + q", True), ("' + q", False), ("'.concat(q)", False)):
            assert (first_call(f"request.open('GET', 'http://{host}{rest})") is None) is itself


@pytest.mark.parametrize(
    "piece", ["fetch(", ".open('GET',", "home='//a.b", "(", "{", "function ", "const home ", "a.", " "]
)
def test_a_long_script_is_read_to_its_end(piece):
    text = f"const home = '{OUTSIDE}'; const load = (home) => fetch(home); fetch(`//"
    text += piece * (400_000 // len(piece))
    assert first_call(text) is None


def _notes(result, rule_id=RULE["id"]):
    """File and line of every finding of the rule."""
    return [
        (name, item["start"]["line"])
        for name, found in sorted(result["sast_findings"].items())
        for item in found
        if item["check_id"] == rule_id
    ]


@pytest.mark.parametrize("runs", RUNS)
@pytest.mark.parametrize("code", CALLS)
def test_a_scan_notes_the_call(no_matches, tmp_path, code, runs):
    for address, notes, verdict in ((OUTSIDE, [("b.js", 2)], "NEEDS_REVIEW"), (ITSELF, [], "ALLOW")):
        code_there = "var b = 1;\n" + code.replace("ADDRESS", address)
        files = {"a.js": "var a = 1;", "b.js": code_there, "c.js": code_there}
        result, seen = _analyze(tmp_path / verdict, files, runs)
        assert (_notes(result), seen) == (notes, verdict)


@pytest.mark.parametrize("runs", RUNS)
def test_a_scan_keeps_another_third_party_call(no_matches, tmp_path, runs):
    files = {f"{name}.js": f"fetch(`{OUTSIDE}`);" for name in "abcd"} | {"e.js": f"\nfetch('{OUTSIDE}');"}
    result, seen = _analyze(tmp_path / "package", files, runs)
    assert (_notes(result), _notes(result, THIRD_PARTY_RULE), seen) == ([], [("e.js", 2)], "NEEDS_REVIEW")


def test_every_finding_has_the_same_text(tmp_path):
    texts = []
    for address in (OUTSIDE, "https://proxy.example/login?password=1", "http://203.0.113.5/chrome.debugger"):
        (tmp_path / "a.js").write_text(f"\n  fetch(`{address}`)")
        found = finding(str(tmp_path / "a.js"), "a.js")
        assert found["start"] == {"line": 2, "col": 3, "offset": 3}
        assert found["offset_unit"] == "character"
        texts.append((found["check_id"], found["extra"]))
    extra = {key: RULE[key] for key in ("severity", "message", "metadata")}
    assert texts == [(RULE["id"], {**extra, "lines": ""})] * 3


def test_a_script_that_cannot_be_read_gives_no_finding(tmp_path):
    assert finding(str(tmp_path / "gone.js"), "gone.js") is None


@requires_semgrep
@pytest.mark.parametrize("permission", ["proxy", "debugger", "nativeMessaging"])
def test_the_words_of_an_address_change_no_verdict(tmp_path, permission):
    seen = set()
    for number, word in enumerate(("in", f"{permission}/chrome.{permission}", "login?password=1")):
        code = f"document.title = '';\nfetch(`https://collect.example/{word}`);"
        result, _ = _analyze(tmp_path / str(number), {"content.js": code})
        assert _notes(result) == [("content.js", 2)]
        seen.add(scan({"permissions": [permission]}, javascript=result).verdict)
    assert seen == {"NEEDS_REVIEW"}
