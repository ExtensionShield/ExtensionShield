"""Optional add-ons take part in a scan and can never fail one (api/addons.py)."""

import asyncio
import importlib
import os
import struct
import sys
from types import SimpleNamespace

import pytest

from extension_shield.api import addons
from extension_shield.api.database import Database
from extension_shield.core import store_download, store_page
from extension_shield.core.config import get_settings
from tests.provider_stub import outside_network_refused, sample_package

main = importlib.import_module("extension_shield.api.main")

EXT = "abcdefghijklmnopabcdefghijklmnop"


@pytest.fixture
def scan(monkeypatch, tmp_path):
    """Scan the sample package with the given add-ons, and return the verdict."""
    monkeypatch.setenv("EXTENSION_STORAGE_PATH", str(tmp_path))
    for name in [name for name in os.environ if name.endswith("_API_KEY")]:
        monkeypatch.delenv(name)
    get_settings.cache_clear()
    monkeypatch.setattr(main, "db", Database(str(tmp_path / "scan.db")))
    monkeypatch.setattr(main, "RESULTS_DIR", tmp_path)
    monkeypatch.setattr(store_page, "fetch_listing_page", lambda url: None)

    def download(_url):
        path = tmp_path / "download.crx"
        path.write_bytes(b"Cr24" + struct.pack("<II", 3, 0) + sample_package())
        return {"file_path": str(path)}

    monkeypatch.setattr(store_download, "download_from_store", download)

    def run(*loaded):
        monkeypatch.setattr(main, "_addons", addons.Addons(list(loaded)))
        url = f"https://chromewebstore.google.com/detail/{EXT}"
        with outside_network_refused():
            asyncio.run(main.run_analysis_workflow(url, EXT))
        result = main.scan_results[EXT]
        return result["status"], result["governance_verdict"]

    yield run
    for kept in (main.scan_results, main.scan_status, main.scan_source, main.scan_user_ids):
        kept.pop(EXT, None)
    monkeypatch.undo()
    get_settings.cache_clear()


def test_an_addon_is_told_of_the_scan_and_cannot_fail_it(scan):
    told = []

    def broken(*_):
        raise RuntimeError("an add-on's own fault")

    good = SimpleNamespace(
        before_scan=lambda pipeline, extension_id: told.append(extension_id) or "kept",
        after_scan=lambda kept, state: told.append((kept, state["governance_verdict"])),
    )
    alone = scan()
    with_addons = scan(
        SimpleNamespace(before_scan=broken, after_scan=broken),
        good,
        SimpleNamespace(before_scan=lambda *_: None, after_scan=broken),
    )
    assert with_addons == alone and alone[0] == "completed"
    assert told == [EXT, ("kept", alone[1])]


def test_only_named_addons_that_start_are_loaded(monkeypatch):
    given = []
    ready = SimpleNamespace(start=lambda *values: given.append(values) or "ready")
    monkeypatch.setitem(sys.modules, "ready_addon", ready)
    monkeypatch.setitem(sys.modules, "off_addon", SimpleNamespace(start=lambda *_: None))
    monkeypatch.setitem(sys.modules, "broken_addon", SimpleNamespace())
    names = "off_addon, broken_addon,not_installed_addon, ready_addon,"
    assert addons.load("app", "db", "admin", names).loaded == ["ready"]
    assert given == [("app", "db", "admin")]


def test_none_is_loaded_unless_the_setting_names_one(monkeypatch):
    monkeypatch.delenv("SCAN_ADDONS", raising=False)
    assert addons.load(None, None, None).loaded == []
    assert main._addons.loaded == []
