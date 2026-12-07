"""Archives whose entry names are ambiguous must not reach complete coverage."""

import json
import warnings
import zipfile

import pytest

from extension_shield.core.analyzers.code_inventory import build_inventory
from extension_shield.utils import extension

MANIFEST = json.dumps({"manifest_version": 3, "name": "a", "version": "1", "background": {"service_worker": "bg.js"}})


@pytest.fixture
def storage(monkeypatch, tmp_path):
    monkeypatch.setenv("EXTENSION_STORAGE_PATH", str(tmp_path / "storage"))
    extension.get_settings.cache_clear() if hasattr(extension.get_settings, "cache_clear") else None
    yield tmp_path
    extension.get_settings.cache_clear() if hasattr(extension.get_settings, "cache_clear") else None


def _archive(path, entries):
    with warnings.catch_warnings():
        warnings.simplefilter("ignore")  # zipfile warns about the duplicate name
        with zipfile.ZipFile(path, "w") as archive:
            for name, text in entries:
                archive.writestr(name, text)
    return str(path)


@pytest.mark.parametrize("entries, expected", [
    ([("bg.js", "eval(1)"), ("bg.js", "1")], ["bg.js: duplicate archive entry"]),
    ([("bg.js", "1"), ("BG.js", "eval(1)")], ["BG.js: case-colliding archive entry"]),
    ([("bg.js", "1"), ("lib/a.js", "2")], []),
])
def test_extraction_records_ambiguous_entry_names(storage, entries, expected):
    package = _archive(storage / "pkg.zip", [("manifest.json", MANIFEST), *entries])
    root = extension.extract_extension_crx(package)
    assert extension.archive_anomalies(root) == expected
    inventory = build_inventory(root, json.loads(MANIFEST), extension.archive_anomalies(root))
    assert [item for item in inventory.unaccounted if "archive entry" in item] == expected


def test_anomalies_follow_a_nested_extension_root(storage):
    package = _archive(
        storage / "pkg.zip",
        [("ext/manifest.json", MANIFEST), ("ext/bg.js", "eval(1)"), ("ext/bg.js", "1")],
    )
    root = extension.extract_extension_crx(package)
    assert root.endswith("ext")
    assert extension.archive_anomalies(root) == ["ext/bg.js: duplicate archive entry"]


def test_unknown_directory_has_no_anomalies(tmp_path):
    assert extension.archive_anomalies(str(tmp_path)) == []
    assert extension.archive_anomalies(None) == []
