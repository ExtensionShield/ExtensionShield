"""Code inventory: executable HTML content and script references of any extension."""

import time

import pytest

from extension_shield.core.analyzers import code_inventory, script_paths
from extension_shield.core.analyzers.code_inventory import build_inventory
from extension_shield.governance.signal_pack import CODE_INVENTORY_VERSION

WORKER = {"manifest_version": 3, "background": {"service_worker": "worker.js"}}


def _inventory(tmp_path, files, manifest=WORKER):
    for name, text in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return build_inventory(str(tmp_path), manifest)


def test_inventory_never_claims_a_newer_version_than_scoring_requires():
    # Equal on a full build; lower on a rollback build (tests/test_coverage_floor.py).
    assert code_inventory.INVENTORY_VERSION <= CODE_INVENTORY_VERSION


def test_plain_package_has_only_files(tmp_path):
    inv = _inventory(tmp_path, {"worker.js": "chrome.runtime.onInstalled.addListener(() => {});"})
    assert inv.files == {"worker.js"}
    assert inv.unaccounted == []


@pytest.mark.parametrize(
    "html, label",
    [
        ("<script>eval(location.hash.slice(1))</script>", "sandbox.html#inline-script-1"),
        ('<button onclick="run()">go</button>', "sandbox.html#onclick-handler-1"),
        ('<a href="javascript:alert(1)">x</a>', "sandbox.html#javascript-url-1"),
        ('<iframe srcdoc="&lt;script&gt;x()&lt;/script&gt;"></iframe>', "sandbox.html#srcdoc#inline-script-1"),
    ],
)
def test_inline_html_code_is_unaccounted(tmp_path, html, label):
    inv = _inventory(tmp_path, {"worker.js": "1", "sandbox.html": html})
    assert inv.inline == [label]


@pytest.mark.parametrize(
    "html",
    [
        '<script type="application/json">{"a": 1}</script>',
        '<script type="text/template"><b>x</b></script>',
        '<a href="javascript:void(0)">x</a>',
        "<script></script>",
    ],
)
def test_data_scripts_and_no_op_links_are_not_code(tmp_path, html):
    inv = _inventory(tmp_path, {"worker.js": "1", "popup.html": html})
    assert inv.unaccounted == []


def test_script_src_is_resolved_whatever_the_extension(tmp_path):
    inv = _inventory(
        tmp_path,
        {"worker.js": "1", "ui/page.html": '<script src="../lib/core.txt"></script>', "lib/core.txt": "2"},
    )
    assert "lib/core.txt" in inv.files
    assert inv.unaccounted == []


def test_import_scripts_with_a_data_extension_is_counted(tmp_path):
    inv = _inventory(tmp_path, {"worker.js": "importScripts('lib.dat');", "lib.dat": "3"})
    assert inv.files == {"worker.js", "lib.dat"}


def test_referenced_files_are_followed(tmp_path):
    inv = _inventory(
        tmp_path,
        {"worker.js": "importScripts('a.bin');", "a.bin": "import './b.data';", "b.data": "new Worker('c.x')", "c.x": "4"},
    )
    assert inv.files == {"worker.js", "a.bin", "b.data", "c.x"}


@pytest.mark.parametrize(
    "files, expected",
    [
        ({"worker.js": "importScripts(base + 'x.js');"}, "worker.js: importScripts() with a computed path"),
        ({"worker.js": "import(name)"}, "worker.js: import() with a computed path"),
        (
            {"worker.js": "chrome.scripting.executeScript({target, files: [f]})"},
            "worker.js: chrome.scripting file list with a computed path",
        ),
    ],
)
def test_unresolvable_references_are_unaccounted(tmp_path, files, expected):
    inv = _inventory(tmp_path, files)
    assert expected in inv.unresolved


# -- inventory v5: references to files the package does not contain ------------

def test_a_file_that_is_not_in_the_package_is_absent_not_unaccounted(tmp_path):
    inv = _inventory(
        tmp_path,
        {"worker.js": "importScripts('gone.js');", "popup.html": '<script src="old/build.js"></script>'},
    )
    assert sorted(inv.absent) == [
        "popup.html: 'old/build.js' is not in the package",
        "worker.js: 'gone.js' is not in the package",
    ]
    assert inv.unaccounted == []


def test_a_fetch_handler_keeps_missing_files_unaccounted(tmp_path):
    """A service worker can answer a request for a script the package lacks."""
    inv = _inventory(
        tmp_path,
        {
            "worker.js": "self.addEventListener('fetch', e => e.respondWith(fetch(remote)));",
            "popup.html": '<script src="ghost.js"></script>',
        },
    )
    assert inv.absent == []
    assert inv.unresolved == ["popup.html: 'ghost.js' is not in the package"]


def test_a_fetch_handler_found_late_still_counts(tmp_path):
    inv = _inventory(
        tmp_path,
        {
            "worker.js": "importScripts('lib/missing.js'); importScripts('wrong/place/extra.bin');",
            "extra.bin": "self.onfetch = handler;",
        },
    )
    assert inv.absent == []
    assert "worker.js: 'lib/missing.js' is not in the package" in inv.unresolved


def test_a_missing_path_whose_file_name_exists_elsewhere_counts_that_file(tmp_path):
    """The base a worker path is resolved against is a guess."""
    inv = _inventory(
        tmp_path,
        {"js/page.js": "new Worker('worker.dat')", "worker.dat": "5", "worker.js": "1"},
    )
    assert "worker.dat" in inv.files
    assert inv.absent == []


def test_a_path_above_the_package_root_is_resolved_from_the_root(tmp_path):
    inv = _inventory(
        tmp_path,
        {"worker.js": "1", "pages/popup.html": '<script src="../../shared.code"></script>', "shared.code": "2"},
    )
    assert "shared.code" in inv.files
    assert inv.unaccounted == []


def test_a_path_above_the_root_with_no_such_file_is_absent(tmp_path):
    inv = _inventory(tmp_path, {"worker.js": "importScripts('../up.js');"})
    assert inv.absent == ["worker.js: '../up.js' is not in the package"]
    assert inv.unaccounted == []


def test_a_manifest_script_above_the_root_stays_unaccounted(tmp_path):
    inv = _inventory(
        tmp_path, {"worker.js": "1"}, {"background": {"service_worker": "../worker.js"}}
    )
    assert inv.unresolved == ["manifest background.service_worker: '../worker.js' is outside the package"]


def test_pieces_of_a_computed_path_are_not_looked_up(tmp_path):
    inv = _inventory(tmp_path, {"worker.js": "const base = 'lib/'; importScripts(base + 'helper.js');"})
    assert inv.unresolved == ["worker.js: importScripts() with a computed path"]


def test_remote_script_is_unaccounted(tmp_path):
    inv = _inventory(
        tmp_path, {"worker.js": "1", "popup.html": '<script src="https://cdn.example.test/x.js"></script>'}
    )
    assert inv.remote == ["popup.html: https://cdn.example.test/x.js"]


def test_scripting_file_list_is_resolved_from_the_package_root(tmp_path):
    inv = _inventory(
        tmp_path,
        {"bg/worker.js": "chrome.scripting.executeScript({target, files: ['inject/a.payload']})", "inject/a.payload": "5"},
        {"background": {"service_worker": "bg/worker.js"}},
    )
    assert inv.files == {"bg/worker.js", "inject/a.payload"}
    assert inv.unaccounted == []


def test_missing_manifest_script_is_unaccounted(tmp_path):
    inv = _inventory(tmp_path, {"other.js": "1"})
    assert inv.unresolved == ["manifest background.service_worker: 'worker.js' is not in the package"]


def test_bare_module_specifier_is_unaccounted(tmp_path):
    inv = _inventory(tmp_path, {"worker.js": "import x from 'lodash';"})
    assert inv.unresolved == ["worker.js: unresolved module 'lodash'"]


# -- inventory v3: unreadable files and ambiguous archives ---------------------

INLINE_PAGE = "<html><body><script>eval('1')</script></body></html>"


def _write(tmp_path, name, data):
    path = tmp_path / name
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_bytes(data)


@pytest.mark.parametrize("encoding, bom", [("utf-16", b""), ("utf-16-be", b"\xfe\xff"), ("utf-8", b"\xef\xbb\xbf"), ("latin-1", b"")])
def test_inline_script_is_found_whatever_the_page_encoding(tmp_path, encoding, bom):
    _write(tmp_path, "page.html", bom + INLINE_PAGE.encode(encoding))
    inv = build_inventory(str(tmp_path), {})
    assert inv.inline == ["page.html#inline-script-1"]
    assert inv.unreadable == []


def test_utf16_page_without_script_has_no_code(tmp_path):
    _write(tmp_path, "page.html", "<html><body><p>hello</p></body></html>".encode("utf-16"))
    inv = build_inventory(str(tmp_path), {})
    assert inv.total == 0


def test_oversize_page_is_unaccounted(tmp_path, monkeypatch):
    monkeypatch.setattr(code_inventory, "_MAX_TEXT_BYTES", 64)
    _write(tmp_path, "page.html", (INLINE_PAGE + " " * 64).encode())
    inv = build_inventory(str(tmp_path), {})
    assert inv.unreadable == ["page.html: page larger than 0 MB"]
    assert inv.unaccounted == inv.unreadable


def test_oversize_script_is_unaccounted_and_still_counted(tmp_path, monkeypatch):
    monkeypatch.setattr(code_inventory, "_MAX_TEXT_BYTES", 8)
    _write(tmp_path, "worker.js", b"importScripts('lib.dat');")
    inv = build_inventory(str(tmp_path), {})
    assert inv.files == {"worker.js"}
    assert inv.unreadable == ["worker.js: script larger than 0 MB"]


def test_unreadable_page_is_unaccounted(tmp_path, monkeypatch):
    _write(tmp_path, "page.html", INLINE_PAGE.encode())

    def denied(self):
        raise PermissionError("denied")

    monkeypatch.setattr(code_inventory.Path, "read_bytes", denied)
    inv = build_inventory(str(tmp_path), {})
    assert inv.unreadable == ["page.html: page could not be read"]


def test_utf16_script_references_are_followed(tmp_path):
    _write(tmp_path, "worker.js", "importScripts('lib.dat');".encode("utf-16"))
    _write(tmp_path, "lib.dat", b"1")
    inv = build_inventory(str(tmp_path), {})
    assert inv.files == {"worker.js", "lib.dat"}


def test_archive_anomalies_are_unaccounted(tmp_path):
    _write(tmp_path, "worker.js", b"1")
    inv = build_inventory(str(tmp_path), {}, ["worker.js: duplicate archive entry"])
    assert inv.unaccounted == ["worker.js: duplicate archive entry"]
    assert inv.total == 2


# -- inventory v6: script paths built in the source -----------------------------

SCRIPTING = "chrome.scripting.executeScript({target, files: [%s]})"


@pytest.mark.parametrize(
    "load",
    [
        "importScripts('lib/' + 'core.dat')",
        "importScripts(`lib/${'core'}.dat`)",
        "importScripts(chrome.runtime.getURL('lib/core.dat'))",
        "import(chrome.runtime.getURL('/lib/core.dat'))",
        "new Worker(new URL('lib/core.dat', import.meta.url))",
        "new Worker(new URL('./lib/core.dat', import.meta.url), {type: 'module'})",
        SCRIPTING % "'lib/' + 'core.dat'",
        "chrome.tabs.executeScript(tab, {file: 'lib/' + 'core.dat'})",
    ],
)
def test_a_path_written_out_in_the_source_is_resolved(tmp_path, load):
    inv = _inventory(tmp_path, {"worker.js": load, "lib/core.dat": "1"})
    assert inv.files == {"worker.js", "lib/core.dat"}
    assert inv.unaccounted == []


def test_both_sides_of_a_conditional_are_resolved(tmp_path):
    inv = _inventory(
        tmp_path, {"worker.js": "importScripts(dev ? 'a.dat' : 'b.dat')", "a.dat": "1", "b.dat": "2"}
    )
    assert inv.files == {"worker.js", "a.dat", "b.dat"}
    assert inv.unaccounted == []


def test_a_remote_address_written_in_pieces_is_remote(tmp_path):
    inv = _inventory(tmp_path, {"worker.js": "importScripts('https://cdn.example.test/' + 'x.js')"})
    assert inv.remote == ["worker.js: https://cdn.example.test/x.js"]
    assert inv.unresolved == []


@pytest.mark.parametrize(
    "load",
    [
        SCRIPTING % "'lang/' + code + '.js'",
        SCRIPTING % "`lang/${code}.js`",
        SCRIPTING % "'/lang/' + code + '.js'",
        SCRIPTING % "'lang/' + (code || fallback) + '.JS'",
        "chrome.scripting.registerContentScripts([{id, matches, js: ['lang/' + code + '.js']}])",
        "chrome.tabs.executeScript(tab, {file: 'lang/' + code + '.js'})",
    ],
)
def test_a_computed_name_in_a_known_folder_is_covered_by_the_scripts_there(tmp_path, load):
    """Chrome reads the path as a packaged file, and every packaged script is listed."""
    inv = _inventory(
        tmp_path, {"worker.js": load, "lang/en.js": "1", "lang/fr.js": "2", "lang/notes.txt": "3"}
    )
    assert inv.files == {"worker.js", "lang/en.js", "lang/fr.js"}
    assert inv.unaccounted == []
    assert len(inv.patterns) == 1
    assert inv.patterns[0].endswith("names 2 packaged scripts")


def test_every_file_a_pattern_can_name_is_counted_as_code(tmp_path):
    """Also one the extension rule misses: ".js" alone is a name, not an extension."""
    inv = _inventory(
        tmp_path,
        {"worker.js": SCRIPTING % "'lang/' + code + '.js'", "lang/en.js": "1", "lang/.js": "2"},
    )
    assert inv.files == {"worker.js", "lang/en.js", "lang/.js"}
    assert inv.unaccounted == []


def test_a_covered_pattern_is_reported(tmp_path):
    inv = _inventory(
        tmp_path, {"worker.js": SCRIPTING % "'lang/' + code + '.js'", "lang/en.js": "1"}
    )
    assert inv.patterns == ["worker.js: chrome.scripting file list 'lang/*.js' names 1 packaged script"]


def test_where_the_unknown_part_comes_from_does_not_matter_for_a_scripting_file(tmp_path):
    """A fetched name can only pick among the packaged scripts in the folder."""
    source = "fetch(remote).then(r => r.text()).then(code => %s);" % (SCRIPTING % "'lang/' + code + '.js'")
    inv = _inventory(tmp_path, {"worker.js": source, "lang/en.js": "1"})
    assert inv.unaccounted == []
    assert len(inv.patterns) == 1


@pytest.mark.parametrize(
    "path",
    [
        # It can climb out of its folder.
        "'../' + name + '.js'",
        "'lang/../' + name + '.js'",
        "'lang/' + name + '/../x.js'",
        # No folder is fixed.
        "name + '.js'",
        "'/' + name + '.js'",
        "'./' + name + '.js'",
        "'lang' + name + '.js'",
        "'//lang/' + name + '.js'",
        "'https://cdn.example.test/lang/' + name + '.js'",
        # The ending is not fixed, or is not a script's.
        "'lang/' + name",
        "'lang/' + name + '.json'",
        "'lang/' + name + '.js?v=' + version",
        "'lang/' + name + '.js#' ",
        # Not a plain path.
        r"'lang/sub\\' + name + '.js'",
        "chrome.runtime.getURL('lang/' + name + '.js')",
        # Nothing in the package fits.
        "'other/' + name + '.js'",
        "'lang/' + name + '.mjs'",
    ],
)
def test_a_computed_name_that_is_not_pinned_to_packaged_scripts_stays_unaccounted(tmp_path, path):
    inv = _inventory(
        tmp_path,
        {"worker.js": SCRIPTING % path, "top.js": "1", "lang/en.js": "2", "lang/data.json": "{}"},
    )
    assert inv.unresolved == ["worker.js: chrome.scripting file list with a computed path"]
    assert inv.patterns == []


@pytest.mark.parametrize(
    "load",
    [
        "importScripts('lang/' + name + '.js')",
        "importScripts(`lang/${name}.js`)",
        "importScripts(chrome.runtime.getURL('lang/' + name + '.js'))",
        "import('./lang/' + name + '.js')",
        "new Worker('lang/' + name + '.js')",
        "new Worker(new URL('lang/' + name + '.js', import.meta.url))",
        SCRIPTING % "name",
        "chrome.scripting.executeScript({target, files: names})",
        "chrome.tabs.executeScript(tab, {file: name})",
    ],
)
def test_a_name_built_from_fetched_data_stays_unaccounted(tmp_path, load):
    """importScripts, import() and Worker take a URL: "?" in the unknown part cuts the ending off."""
    source = "fetch(remote).then(r => r.json()).then(({name, names}) => { %s });" % load
    inv = _inventory(tmp_path, {"worker.js": source, "lang/en.js": "1"})
    assert len(inv.unresolved) == 1
    assert inv.unresolved[0].endswith("with a computed path")
    assert inv.patterns == []


@pytest.mark.parametrize(
    "load",
    [
        "importScripts(...urls)",
        "importScripts('a.js', ...more)",
        "importScripts((a + b) / 2 + '.js')",
        "importScripts(name <!-- ? 'a.js' : 'b.js'\n)",
        "importScripts(+'a.js')",
        "importScripts(...dev ? 'ab' : 'cd')",
        "new Worker(new URL('a.js', location.href))",
        "new Worker(String('a.js'))",
        "importScripts(path += dev ? 'a.js' : 'b.js')",
        "new Worker(of /1 ? 'x.dat' : 'x.dat' /1 ? 'a.js' : 'a.js')",
        "new Worker(`a.js)",
        SCRIPTING % "'lang/' + name + +'.js'",
        SCRIPTING % "...base, 'a.js'",
        SCRIPTING % "...dev ? 'ab' : 'cd'",
        SCRIPTING % "{code: 'run()'}",
    ],
)
def test_a_reference_that_cannot_be_read_stays_unaccounted(tmp_path, load):
    inv = _inventory(tmp_path, {"worker.js": load, "a.js": "1"})
    assert len(inv.unresolved) == 1
    assert inv.unresolved[0].endswith("with a computed path")


def test_a_scripting_path_is_a_file_name_not_a_url(tmp_path):
    """Chrome opens the file the text names: "%41" and "#" are part of the name."""
    inv = _inventory(
        tmp_path,
        {
            "worker.js": SCRIPTING % "'inject/p%41yload.dat', 'inject/b#1.dat'",
            "inject/p%41yload.dat": "1",
            "inject/b#1.dat": "2",
        },
    )
    assert inv.files == {"worker.js", "inject/p%41yload.dat", "inject/b#1.dat"}
    assert inv.absent == []


@pytest.mark.parametrize(
    "reference",
    [
        r"lib\\core.dat",
        r"lib%5Ccore.dat",
        r"\x01lib/core.dat",
        r"lib/co\nre.dat",
        r"lib/co\tre.dat",
        "LIB/CORE.DAT",
        "lib/core.dat.",
    ],
)
def test_a_reference_is_looked_up_as_the_browser_reads_it(tmp_path, reference):
    """A URL loses control characters, tabs and line breaks, and "\\" is "/".
    Windows and macOS open a file whatever the case of its name."""
    inv = _inventory(tmp_path, {"worker.js": f"importScripts('{reference}')", "lib/core.dat": "1"})
    assert "lib/core.dat" in {name.lower() for name in inv.files}
    assert inv.absent == []


def test_a_remote_address_with_a_tab_in_it_is_remote(tmp_path):
    inv = _inventory(
        tmp_path,
        {"worker.js": "1", "popup.html": '<script src="ht&#9;tps://cdn.example.test/x.js"></script>'},
    )
    assert inv.remote == ["popup.html: https://cdn.example.test/x.js"]
    assert inv.absent == []


@pytest.mark.parametrize("address", ["blob:made-at-run-time", "filesystem:chrome-extension://x/temporary/a.js"])
def test_an_address_for_a_script_made_at_run_time_is_unaccounted(tmp_path, address):
    """It names nothing in the package, and something can still load from it."""
    inv = _inventory(tmp_path, {"worker.js": f"importScripts('{address}')", "a.js": "1"})
    assert len(inv.unresolved) == 1
    assert inv.absent == []


LONG_NAME = "a" * 300 + ".dat"


@pytest.mark.parametrize(
    "files, manifest, source",
    [
        ({"worker.js": "1", "popup.html": f'<script src="{LONG_NAME}"></script>'}, WORKER, "popup.html"),
        ({"worker.js": f"importScripts('{LONG_NAME}')"}, WORKER, "worker.js"),
        ({"worker.js": SCRIPTING % f"'{LONG_NAME}'"}, WORKER, "worker.js"),
        ({}, {"background": {"service_worker": LONG_NAME}}, "manifest background.service_worker"),
    ],
)
def test_a_name_too_long_to_be_a_file_is_unaccounted(tmp_path, files, manifest, source):
    """The file system refuses to look it up. The inventory goes on, and keeps the reference."""
    inv = _inventory(tmp_path, files, manifest)
    assert len(inv.unresolved) == 1
    assert inv.unresolved[0].startswith(f"{source}: '{LONG_NAME[:9]}")
    assert inv.unresolved[0].endswith("could not be looked up")
    assert inv.absent == []


def test_a_manifest_path_is_a_file_name_and_is_not_cleaned_up(tmp_path):
    inv = _inventory(
        tmp_path, {"lib/worker.js": "1"}, {"background": {"service_worker": "lib\\worker.js"}}
    )
    assert inv.unresolved == [
        "manifest background.service_worker: 'lib\\worker.js' is not in the package"
    ]


def test_a_module_name_is_bare_whatever_a_url_would_make_of_it(tmp_path):
    inv = _inventory(tmp_path, {"worker.js": r"import('.\\lib\\core.js')", "lib/core.js": "1"})
    assert inv.unresolved == ["worker.js: unresolved module '.\\lib\\core.js'"]


def test_a_file_is_read_in_proportion_to_its_length(tmp_path, monkeypatch):
    """A file list left open on every line is not read again from each line."""
    text = "chrome.scripting.executeScript;" + "files: a " * 20_000
    spans = []
    tokens = script_paths._tokens

    def counted(text, pos, depth=0, stop="", limit=None):
        if not depth:
            spans.append(limit - pos)
        return tokens(text, pos, depth, stop, limit)

    monkeypatch.setattr(script_paths, "_tokens", counted)
    inv = _inventory(tmp_path, {"worker.js": text})
    assert sum(spans) <= len(text) + 4 * script_paths._MAX_SPAN
    assert set(inv.unresolved) == {"worker.js: chrome.scripting file list with a computed path"}


def test_a_call_there_is_no_allowance_left_for_is_a_computed_path(tmp_path):
    """Also one that could have been read: what is not read is not resolved."""
    unclosed = "importScripts(a " * 20_000
    inv = _inventory(
        tmp_path, {"worker.js": unclosed + "\nimportScripts('late.dat')", "late.dat": "1"}
    )
    assert inv.files == {"worker.js"}
    assert set(inv.unresolved) == {"worker.js: importScripts() with a computed path"}


def test_only_so_many_patterns_are_looked_up(tmp_path, monkeypatch):
    """Each look-up goes through every packaged file. The same pattern is looked up once."""
    monkeypatch.setattr(code_inventory, "_MAX_PATTERNS", 2)
    lists = [SCRIPTING % f"'lang{n}/' + code + '.js'" for n in (0, 1, 0, 1, 2)]
    files = {"lang0/a.js": "1", "lang1/a.js": "1", "lang2/a.js": "1"}
    inv = _inventory(tmp_path, {"worker.js": ";".join(lists), **files})
    assert len(inv.patterns) == 4
    assert inv.unresolved == ["worker.js: chrome.scripting file list with a computed path"]


def test_every_importscripts_argument_is_read(tmp_path):
    inv = _inventory(
        tmp_path, {"worker.js": "importScripts('a.dat', name, 'b.dat')", "a.dat": "1", "b.dat": "2"}
    )
    assert inv.files == {"worker.js", "a.dat", "b.dat"}
    assert inv.unresolved == ["worker.js: importScripts() with a computed path"]


@pytest.mark.parametrize(
    "text",
    [
        "const help = 'Use import(...) to load a module';",
        "throw new Error('importScripts(<url>) failed');",
        "const pattern = /import(?:Scripts)?/;",
        "class Loader { async import(name) { return this.cache[name]; } }",
        "const loaders = { import(name) { return name; } };",
        "if (/^file:/.test(url) || url.startsWith('file://')) chrome.tabs.executeScript(id, {code});",
        "const note = 'files: none'; chrome.scripting.executeScript({target, func});",
    ],
)
def test_text_that_only_looks_like_a_reference_is_not_one(tmp_path, text):
    inv = _inventory(tmp_path, {"worker.js": text})
    assert inv.unaccounted == []
    assert inv.absent == []


@pytest.mark.parametrize(
    "text, modules",
    [
        ("import a from './a.js';", ["./a.js"]),
        ('import "./a.js"\nexport * from "./b.js"', ["./a.js", "./b.js"]),
        ("x();import{a,\n b}from'./a.js'", ["./a.js"]),
        ("if (x) {}  export { a as b } from './a.js'", ["./a.js"]),
        ("\n\n   import './a.js'", ["./a.js"]),
        ("const s = 1, import a from './a.js'", []),
        ("export 'a.js'", []),
        ("import a from './a.js\"", []),
        ("import a; from './a.js'", []),
        ("import(a); b from './a.js'", []),
        ("import a from './a.js' import b from './b.js'", ["./a.js"]),
        ("export const a = 1\nexport default b\nimport c from './c.js'", ["./c.js"]),
    ],
)
def test_static_imports_are_read_one_statement_at_a_time(text, modules):
    assert list(code_inventory._static_imports(text)) == modules


@pytest.mark.parametrize(
    "text",
    [
        "\n" * 1_000_000 + "import a from './a.js'",
        "export a\n" * 200_000,
        "export a\n" * 200_000 + "from 'a.js\"",
        ("\n" * 40 + "import") * 20_000,
    ],
)
def test_reading_static_imports_takes_time_in_step_with_the_text(text):
    started = time.perf_counter()
    list(code_inventory._static_imports(text))
    assert time.perf_counter() - started < 5


# -- inventory v7: code in a file of any name -----------------------------------

SCRIPT = "chrome.runtime.onMessage.addListener((m) => fetch(m.url));\n"


@pytest.mark.parametrize(
    "name, data",
    [
        ("lib/helper.txt", SCRIPT.encode()),
        ("assets/style.css", SCRIPT.encode()),
        ("data/table", SCRIPT.encode()),
        ("lib/helper.dat", b"\xef\xbb\xbf" + SCRIPT.encode()),
        ("lib/helper.dat", SCRIPT.encode("utf-16")),
        ("page.html", ("<!-- a comment\n" + SCRIPT).encode()),
    ],
)
def test_a_file_of_any_name_whose_text_could_run_as_a_script_is_code(tmp_path, name, data):
    _write(tmp_path, "worker.js", b"1")
    _write(tmp_path, name, data)
    inv = build_inventory(str(tmp_path), WORKER)
    assert inv.files == {"worker.js", name}
    assert inv.unaccounted == []


def test_text_that_parses_as_a_script_is_code_even_when_it_reads_as_notes(tmp_path):
    # A label followed by a comment: a valid script.
    _write(tmp_path, "notes.md", b"Source:\nhttps://example.test/lib.js\nload()\n")
    inv = build_inventory(str(tmp_path), {})
    assert inv.files == {"notes.md"}
    assert inv.text_only == {"notes.md"}


def test_a_named_file_is_not_counted_only_by_its_text(tmp_path):
    _write(tmp_path, "worker.js", b"importScripts('lib.dat');")
    _write(tmp_path, "lib.dat", b"run()")
    _write(tmp_path, "a/b.txt", b"run()")
    inv = build_inventory(str(tmp_path), WORKER)
    assert inv.files == {"worker.js", "lib.dat", "a/b.txt"}
    assert inv.text_only == {"a/b.txt"}


@pytest.mark.parametrize(
    "name, data",
    [
        ("_locales/en/messages.json", b'{"name": {"message": "Example"}}'),
        ("config.dat", b"[1, 2, 3]\n"),
        ("icon.svg", b'<?xml version="1.0"?>\n<svg xmlns="http://www.w3.org/2000/svg"/>'),
        ("popup.html", b"<!DOCTYPE html><html><body><p>hi</p></body></html>"),
        ("empty.txt", b" \n\t"),
        ("icon.png", b"\x89PNG\r\n\x1a\n" + bytes(range(256))),
        ("legacy.txt", "café();".encode("latin-1")),
        ("LICENSE", b"MIT License\n\nCopyright (c) 2020 Example\n"),
        ("README.md", b"# Example\n\nA short description.\n"),
        ("theme.css", b"body { color: red; }\n"),
        ("theme.min.css", b".a{color:red}.b{margin:0 auto}"),
        ("schema.json", b'{\n  // a comment\n  "type": "object"\n}\n'),
    ],
)
def test_a_file_that_cannot_run_as_a_script_is_not_code(tmp_path, name, data):
    _write(tmp_path, "worker.js", b"1")
    _write(tmp_path, name, data)
    inv = build_inventory(str(tmp_path), WORKER)
    assert inv.files == {"worker.js"}
    assert inv.unaccounted == []


def test_references_in_a_code_file_of_any_name_are_followed(tmp_path):
    _write(tmp_path, "worker.js", b"1")
    _write(tmp_path, "lib/loader.txt", b"importScripts('https://cdn.example.test/x.js');")
    inv = build_inventory(str(tmp_path), WORKER)
    assert "lib/loader.txt" in inv.files
    assert inv.remote == ["lib/loader.txt: https://cdn.example.test/x.js"]


def test_text_too_large_to_read_is_unaccounted(tmp_path, monkeypatch):
    monkeypatch.setattr(code_inventory, "_MAX_TEXT_BYTES", 16)
    _write(tmp_path, "lib/big.txt", SCRIPT.encode())
    inv = build_inventory(str(tmp_path), {})
    assert inv.files == set()
    assert inv.unreadable == ["lib/big.txt: text file larger than 0 MB"]


def test_a_binary_file_larger_than_the_text_limit_is_not_read_in_full(tmp_path, monkeypatch):
    monkeypatch.setattr(code_inventory, "_MAX_TEXT_BYTES", 16)
    _write(tmp_path, "media/clip.bin", b"\xff\xd8\xff" + bytes(64))
    inv = build_inventory(str(tmp_path), {})
    assert inv.total == 0
