"""Code inventory: executable HTML content and script references of any extension."""

import pytest

from extension_shield.core.analyzers import code_inventory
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
