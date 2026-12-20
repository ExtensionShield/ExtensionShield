"""The entropy analyzer judges a library file by its path inside the package.

The library path list names where a package keeps bundled libraries and
minified builds. A script's path inside the package, the one the report shows,
is the only path matched against it, however the package's root is spelled.
Every folder these tests make has a fixed name, and the result they expect is
written out below.
"""

import os
import tempfile
import zipfile
from pathlib import Path
from unittest.mock import MagicMock, patch

import pytest

from extension_shield.core.analyzers.entropy import LIBRARY_PATHS, EntropyAnalyzer
from extension_shield.utils.extension import extract_extension_crx

MANIFEST = '{"manifest_version": 3, "name": "Sample", "version": "1.0"}'
PACKED = (
    "eval(function(p,a,c,k,e,d){return p}('0',0,0,''.split('|'),0,{}));\n"
    "var _0x4f2a1b = '" + "QUJDREVGR0g=" * 12 + "';\n"
)

# The package's own scripts: each one is read.
OWN = {
    "background.js": "chrome.runtime.onInstalled.addListener(() => {});\n",
    "content/page.js": "document.title = 'page';\n",
    "packed/loader.js": PACKED,
}

# Library paths inside the package: each one is skipped, packed code or not.
LIBRARIES = {
    "node_modules/pkg/index.js": PACKED,
    "vendor/helpers.js": PACKED,
    "lib/util.js": PACKED,
    "dist/app.min.js": PACKED,
    "js/jquery-3.7.1.js": PACKED,
    "js/react.production.js": PACKED,
    "js/angular.js": PACKED,
    "js/vue.runtime.js": PACKED,
    "css/bootstrap.bundle.js": PACKED,
}

# The fixed result for this package: its own scripts read, by path inside the
# package; its library paths skipped; the packed loader flagged.
READ = sorted(OWN)
SKIPPED = len(LIBRARIES)
FLAGGED = 1

WORDS = ("node_modules", "vendor", "jquery", "react", "angular", "vue", "bootstrap")

# How the neutral unpacked folder's name ends, as in the comparison's neutral condition.
NEUTRAL = "00000001"


def _assert_fixed(result, prefix=""):
    """``result`` is the fixed result, with ``prefix`` before each path read."""
    assert sorted(item["file_path"] for item in result["file_results"]) == [
        prefix + p for p in READ
    ]
    assert result["files_analyzed"] == len(READ)
    assert result["files_skipped"] == SKIPPED
    assert result["obfuscated_files"] == FLAGGED


def _write(root, folder=""):
    """The package's scripts written into ``root``, under ``folder`` when one is given."""
    for name, text in {**OWN, **LIBRARIES}.items():
        path = Path(root, folder, name)
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
    return str(root)


def _archive(path, folder=""):
    """A zip of the package, with its files under ``folder`` when one is given."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(path, "w") as archive:
        archive.writestr(f"{folder}manifest.json", MANIFEST)
        for name, text in {**OWN, **LIBRARIES}.items():
            archive.writestr(f"{folder}{name}", text)
    return path


def _unpack(archive, storage, name=NEUTRAL):
    """The root a scan unpacks ``archive`` into under ``storage``, in a folder whose name ends in ``name``."""
    settings = MagicMock()
    settings.extension_storage_path = str(storage)
    settings.zip_extract_max_files = 1000
    settings.zip_extract_max_uncompressed_bytes = 10**8

    def fixed(**kwargs):
        folder = os.path.join(kwargs["dir"], kwargs["prefix"] + name)
        os.mkdir(folder, 0o700)
        return folder

    with (
        patch("extension_shield.utils.extension.get_settings", return_value=settings),
        patch.object(tempfile, "mkdtemp", fixed),
    ):
        root = extract_extension_crx(str(archive))
    assert root
    return root


def _chosen(root, work):
    """The names a test chose between ``work`` and the package's root, written as matched paths are."""
    return os.path.relpath(root, os.path.realpath(work)).replace(os.sep, "/") + "/"


@pytest.fixture
def plain(tmp_path):
    """What the analyzer reports for the package unpacked under neutral, fixed names."""
    root = _unpack(_archive(tmp_path / "uploads" / "sample.zip"), tmp_path / "storage")
    assert _chosen(root, tmp_path) == f"storage/extracted_sample.zip_{NEUTRAL}/"
    assert not LIBRARY_PATHS.search(_chosen(root, tmp_path))
    return EntropyAnalyzer().analyze(root)


def test_library_paths_inside_the_package_are_skipped(plain):
    _assert_fixed(plain)


def _above(case, work):
    """The package's root, unpacked under ``work`` as ``case`` sets up."""
    storage, upload = work / "storage", work / "uploads" / "sample.zip"
    if case.startswith("unpacked folder: "):
        return _unpack(_archive(upload), storage, name="0001" + case.split(": ", 1)[1])
    if case == "upload name":
        return _unpack(_archive(work / "uploads" / "react-helper.zip"), storage)
    if case == "storage path":
        return _unpack(_archive(upload), work / "vendor-storage")
    if case == "zipped in a folder":
        return _unpack(_archive(upload, folder="angular-tools/"), storage)
    raise AssertionError(case)


CASES = [f"unpacked folder: {word}" for word in WORDS] + [
    "unpacked folder: lib",
    "upload name",
    "storage path",
    "zipped in a folder",
]


@pytest.mark.parametrize("case", CASES)
def test_folders_above_the_package_change_nothing(case, plain, tmp_path):
    work = tmp_path / "above"
    root = _above(case, work)
    # The names the case chose hold a word from the list...
    assert LIBRARY_PATHS.search(_chosen(root, work))
    # ...and the analyzer reports the fixed result, exactly as for the plain package.
    result = EntropyAnalyzer().analyze(root)
    _assert_fixed(result)
    assert result == plain


SPELLINGS = {
    "a trailing separator": lambda root: root + os.sep,
    "a . component": lambda root: os.path.join(
        os.path.dirname(root), os.curdir, os.path.basename(root)
    ),
    "a doubled separator": lambda root: os.path.dirname(root) + os.sep * 2 + os.path.basename(root),
    "a .. component": lambda root: os.path.join(root, os.pardir, os.path.basename(root)),
}


@pytest.mark.parametrize("spelling", list(SPELLINGS))
def test_equivalent_spellings_of_the_root_give_the_same_result(spelling, tmp_path):
    root = _write(tmp_path / "work" / "pkg")
    canonical = EntropyAnalyzer().analyze(root)
    _assert_fixed(canonical)
    assert EntropyAnalyzer().analyze(SPELLINGS[spelling](root)) == canonical


RELATIVE = {"pkg": "pkg", "./pkg": "./pkg", "through ..": "work/../pkg"}


@pytest.mark.parametrize("spelling", list(RELATIVE))
def test_relative_roots_give_the_same_result(spelling, tmp_path, monkeypatch):
    root = _write(tmp_path / "cwd" / "pkg")
    (tmp_path / "cwd" / "work").mkdir()
    canonical = EntropyAnalyzer().analyze(root)
    _assert_fixed(canonical)
    monkeypatch.chdir(tmp_path / "cwd")
    assert EntropyAnalyzer().analyze(RELATIVE[spelling]) == canonical


def test_a_folder_named_as_the_root_is_judged_inside_the_package(plain, tmp_path, monkeypatch):
    """The relative root ``vendor`` holds the package's own ``vendor/`` folder."""
    assert any(name.startswith("vendor/") for name in LIBRARIES)
    monkeypatch.chdir(tmp_path)
    result = EntropyAnalyzer().analyze(_write(Path("vendor")))
    _assert_fixed(result)
    assert result == plain


def test_a_package_that_repeats_its_roots_path_keeps_its_own_paths(plain, tmp_path, monkeypatch):
    """The package's scripts sit under ``work/pkg/`` inside the relative root ``work/pkg``."""
    monkeypatch.chdir(tmp_path)
    result = EntropyAnalyzer().analyze(_write(Path("work", "pkg"), folder="work/pkg"))
    _assert_fixed(result, prefix="work/pkg/")
    for item in result["file_results"]:
        item["file_path"] = item["file_path"].removeprefix("work/pkg/")
    assert result == plain
