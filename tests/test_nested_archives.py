"""Code inventory: an archive packed inside the package is code nobody looked at."""

import bz2
import gzip
import io
import lzma
import tarfile
import zipfile

import pytest

from extension_shield.core.analyzers.code_inventory import archive_kind, build_inventory
from tests.test_coverage_floor import ROLLBACK_BUILD, _fresh_scan, _verdict

WORKER = {"manifest_version": 3, "background": {"service_worker": "worker.js"}}


def _zip_bytes(name="payload.js", body="eval(atob(x))"):
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        archive.writestr(name, body)
    return buffer.getvalue()


def _tar_bytes():
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w") as archive:
        data = b"eval(1)"
        info = tarfile.TarInfo("payload.js")
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))
    return buffer.getvalue()


ARCHIVES = {
    "ZIP": _zip_bytes(),
    "CRX": b"Cr24\x03\x00\x00\x00" + b"\x00" * 16 + _zip_bytes(),
    "gzip": gzip.compress(b"eval(1)"),
    "bzip2": bz2.compress(b"eval(1)"),
    "xz": lzma.compress(b"eval(1)"),
    "tar": _tar_bytes(),
    "7z": b"7z\xbc\xaf\x27\x1c\x00\x04" + b"\x00" * 24,
    "RAR": b"Rar!\x1a\x07\x01\x00" + b"\x00" * 24,
}


def _inventory(tmp_path, files):
    for name, content in files.items():
        path = tmp_path / name
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_bytes(content if isinstance(content, bytes) else content.encode())
    return build_inventory(str(tmp_path), WORKER)


@pytest.mark.parametrize("kind", sorted(ARCHIVES))
def test_each_archive_format_is_recognised_by_content(kind):
    assert archive_kind(ARCHIVES[kind][:262]) == kind


@pytest.mark.parametrize("kind", sorted(ARCHIVES))
def test_nested_archive_is_unaccounted(tmp_path, kind):
    inv = _inventory(tmp_path, {"worker.js": "1", "assets/bundle.bin": ARCHIVES[kind]})
    assert inv.files == {"worker.js"}
    assert inv.nested_archives == [f"assets/bundle.bin: {kind} archive not opened"]
    assert inv.unaccounted == inv.nested_archives


@pytest.mark.parametrize("name", ["logo.png", "data.json", "strings.txt", "lib.js", "page.html"])
def test_an_archive_is_found_whatever_the_file_is_called(tmp_path, name):
    inv = _inventory(tmp_path, {"worker.js": "1", name: ARCHIVES["ZIP"]})
    assert [entry.split(":")[0] for entry in inv.nested_archives] == [name]


@pytest.mark.parametrize(
    "content",
    [
        b"\x89PNG\r\n\x1a\n" + b"\x00" * 300,
        b'{"PK": "not an archive"}',
        b"BZh is how this sentence starts",
        b"wOF2" + b"\x00" * 300,
        b"",
        b"PK",
    ],
)
def test_ordinary_files_are_not_archives(tmp_path, content):
    inv = _inventory(tmp_path, {"worker.js": "1", "assets/file.bin": content})
    assert inv.nested_archives == []
    assert inv.unaccounted == []


def test_the_archive_is_not_opened(tmp_path):
    inv = _inventory(tmp_path, {"worker.js": "1", "inner.zip": ARCHIVES["ZIP"]})
    assert inv.files == {"worker.js"}
    assert not (tmp_path / "payload.js").exists()


def test_package_with_a_nested_archive_is_reviewed_not_allowed(monkeypatch, tmp_path):
    analysis, pack = _fresh_scan(
        monkeypatch, tmp_path, {"worker.js": "1", "assets/update.zip": ARCHIVES["ZIP"]}
    )
    assert _verdict(pack) == "NEEDS_REVIEW"
    if not ROLLBACK_BUILD:
        coverage = analysis["coverage"]
        assert coverage["state"] == "partial"
        assert coverage["nested_archives"] == 1
        assert "assets/update.zip: ZIP archive not opened" in coverage["unanalyzed_examples"]


def test_the_same_package_without_the_archive_is_allowed(monkeypatch, tmp_path):
    _, pack = _fresh_scan(monkeypatch, tmp_path, {"worker.js": "1", "assets/logo.png": b"\x89PNG"})
    assert _verdict(pack) == ("NEEDS_REVIEW" if ROLLBACK_BUILD else "ALLOW")
