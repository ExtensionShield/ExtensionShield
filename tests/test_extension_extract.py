"""
Tests for extension extraction (zip-bomb limits, zip-slip).
"""

import os
import zipfile
import tempfile
import struct
from pathlib import Path
import pytest
from unittest.mock import patch, MagicMock

from extension_shield.utils.extension import cleanup_downloaded_crx, extract_extension_crx


@pytest.fixture
def temp_dir():
    with tempfile.TemporaryDirectory() as d:
        yield d


def test_zip_bomb_too_many_files(temp_dir):
    """Extract rejects zip when file count exceeds limit."""
    zip_path = os.path.join(temp_dir, "many.zip")
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("a.txt", b"a")
        zf.writestr("b.txt", b"b")
    settings = MagicMock()
    settings.zip_extract_max_files = 1
    settings.zip_extract_max_uncompressed_bytes = 10**9
    settings.extension_storage_path = temp_dir
    with patch("extension_shield.utils.extension.get_settings", return_value=settings):
        with pytest.raises(ValueError) as exc_info:
            extract_extension_crx(zip_path)
        assert "file count" in str(exc_info.value).lower()
        assert "zip-bomb" in str(exc_info.value).lower()


def test_zip_bomb_too_large_total_size(temp_dir):
    """Extract rejects zip when total uncompressed size exceeds limit."""
    zip_path = os.path.join(temp_dir, "large.zip")
    # One file of 1000 bytes; limit 500
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
        zf.writestr("big.txt", b"x" * 1000)
    settings = MagicMock()
    settings.zip_extract_max_files = 100
    settings.zip_extract_max_uncompressed_bytes = 500
    settings.extension_storage_path = temp_dir
    with patch("extension_shield.utils.extension.get_settings", return_value=settings):
        with pytest.raises(ValueError) as exc_info:
            extract_extension_crx(zip_path)
        assert (
            "uncompressed size" in str(exc_info.value).lower()
            or "size" in str(exc_info.value).lower()
        )
        assert "zip-bomb" in str(exc_info.value).lower()


def test_repeated_extractions_use_independent_directories(tmp_path):
    archive = tmp_path / "fixture.zip"
    settings = MagicMock(
        zip_extract_max_files=10,
        zip_extract_max_uncompressed_bytes=1000,
        extension_storage_path=str(tmp_path / "storage"),
    )
    with patch("extension_shield.utils.extension.get_settings", return_value=settings):
        with zipfile.ZipFile(archive, "w") as bundle:
            bundle.writestr("manifest.json", "{}")
            bundle.writestr("original.js", "let version = 1;")
        original = Path(extract_extension_crx(str(archive)))
        with zipfile.ZipFile(archive, "w") as bundle:
            bundle.writestr("manifest.json", "{}")
            bundle.writestr("replacement.js", "let version = 2;")
        replacement = Path(extract_extension_crx(str(archive)))

    assert original != replacement
    assert (original / "original.js").read_text() == "let version = 1;"
    assert sorted(item.name for item in replacement.iterdir()) == [
        "manifest.json",
        "replacement.js",
    ]


def test_crx_keeps_archive_member_named_temp_zip(tmp_path):
    archive = tmp_path / "fixture.crx"
    archive.write_bytes(b"Cr24" + struct.pack("<II", 3, 0))
    with zipfile.ZipFile(archive, "a") as bundle:
        bundle.writestr("manifest.json", "{}")
        bundle.writestr("temp.zip", "synthetic member")
    settings = MagicMock(
        zip_extract_max_files=10,
        zip_extract_max_uncompressed_bytes=1000,
        extension_storage_path=str(tmp_path / "storage"),
    )

    with patch("extension_shield.utils.extension.get_settings", return_value=settings):
        root = Path(extract_extension_crx(str(archive)))

    assert (root / "temp.zip").read_text() == "synthetic member"


def test_cleanup_keeps_file_in_sibling_directory(tmp_path):
    storage = tmp_path / "storage"
    sibling = tmp_path / "storage-sibling"
    storage.mkdir()
    sibling.mkdir()
    file_path = sibling / "fixture.crx"
    file_path.write_text("synthetic contents")
    settings = MagicMock(extension_storage_path=str(storage))

    with patch("extension_shield.utils.extension.get_settings", return_value=settings):
        with pytest.raises(ValueError, match="outside storage directory"):
            cleanup_downloaded_crx(str(file_path))

    assert file_path.read_text() == "synthetic contents"
