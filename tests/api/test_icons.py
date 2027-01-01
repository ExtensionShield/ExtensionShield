"""Extension icons: quick to read, never in the way of other requests, and found where manifests put them."""

import threading
from concurrent.futures import ThreadPoolExecutor

import pytest
from fastapi.testclient import TestClient

from extension_shield.api import main
from extension_shield.api.database import SupabaseDatabase

EXTENSION_ID = "abcd" * 8
ICON = "aWNvbg=="


class FakeTable:
    """Answers like the Supabase client and writes down what was selected."""

    def __init__(self, rows=(), error=None):
        self.rows, self.error, self.selected, self.filters = list(rows), error, [], []

    def table(self, _name):
        return self

    def select(self, columns):
        self.selected.append(columns)
        return self

    def eq(self, column, value):
        self.filters.append((column, value))
        return self

    def order(self, *_args, **_kwargs):
        return self

    def limit(self, _count):
        return self

    def execute(self):
        if self.error and self.selected[-1] != "*":
            raise RuntimeError(self.error)
        column, value = self.filters[-1]
        self.data = [row for row in self.rows if row.get(column) == value]
        return self


def supabase(table):
    database = SupabaseDatabase.__new__(SupabaseDatabase)
    database.client, database.table_scan_results = table, "scan_results"
    return database


def test_an_icon_reads_its_own_columns_not_the_report():
    table = FakeTable([{"extension_id": EXTENSION_ID, "icon_base64": ICON}])
    assert supabase(table).get_icon_record(EXTENSION_ID)["icon_base64"] == ICON
    assert table.selected == ["extracted_path, icon_path, icon_base64, icon_media_type"]


def test_an_icon_is_found_by_the_reports_short_name_too():
    table = FakeTable([{"extension_id": EXTENSION_ID, "slug": "my-notes", "icon_base64": ICON}])
    assert supabase(table).get_icon_record("my-notes")["icon_base64"] == ICON
    assert supabase(FakeTable()).get_icon_record(EXTENSION_ID) is None


@pytest.mark.parametrize("error, reads", [("42703: column does not exist", 2), ("timeout", 1)])
def test_only_a_missing_column_reads_the_whole_row(error, reads):
    table = FakeTable([{"extension_id": EXTENSION_ID, "icon_path": "a.png"}], error)
    found = supabase(table).get_icon_record(EXTENSION_ID)
    assert len(table.selected) == reads
    assert (found or {}).get("icon_path") == ("a.png" if reads == 2 else None)


def test_icons_load_side_by_side_and_other_requests_do_not_wait(monkeypatch):
    together, release, reads = threading.Barrier(4, timeout=10), threading.Event(), []

    def slow_read(extension_id):
        reads.append(extension_id)
        together.wait()
        release.wait(10)
        return {"icon_base64": ICON, "icon_media_type": "image/png"}

    monkeypatch.setattr(main, "_load_icon_record_from_db", slow_read)
    with TestClient(main.app) as client, ThreadPoolExecutor(3) as pool:
        ids = [letter * 32 for letter in "kmn"]
        icons = [pool.submit(client.get, f"/api/scan/icon/{i}") for i in ids]
        together.wait()  # all three reads are under way at the same time
        assert client.get("/health").status_code == 200
        assert not any(icon.done() for icon in icons)
        release.set()
        assert [icon.result().content for icon in icons] == [b"icon"] * 3
    assert sorted(reads) == ids


def test_a_missing_icon_reads_the_database_once(monkeypatch):
    reads = []
    monkeypatch.setattr(main, "_load_icon_record_from_db", lambda i: reads.append(i) or {})
    with TestClient(main.app) as client:
        response = client.get(f"/api/scan/icon/{'p' * 32}")
    assert response.headers["x-extension-icon-source"] == "placeholder"
    assert len(reads) == 1


@pytest.mark.parametrize(
    "manifest, file",
    [
        ({"icons": {"128": "/assets/art/tomato-128.png"}}, "assets/art/tomato-128.png"),
        (
            {"icons": {}, "action": {"default_icon": {"16": "Clear.png", "128": "Clear.png"}}},
            "Clear.png",
        ),
        ({"browser_action": {"default_icon": "/art/button.png"}}, "art/button.png"),
    ],
)
def test_finds_icons_where_manifests_put_them(tmp_path, manifest, file):
    (tmp_path / file).parent.mkdir(parents=True, exist_ok=True)
    (tmp_path / file).write_bytes(b"icon")
    root = str(tmp_path)
    found = main.extract_icon_path(manifest, root) or main._find_icon_path_on_disk(root, manifest)
    assert found == file
    assert main._extract_icon_blob_for_storage(found, root) == (ICON, "image/png")


@pytest.mark.parametrize("path", ["../outside.png", "/../outside.png", "", None, 7])
def test_never_takes_an_icon_from_outside_the_extension(tmp_path, path):
    (tmp_path / "outside.png").write_bytes(b"secret")
    root = tmp_path / "extension"
    root.mkdir()
    manifest = {"icons": {"128": path}, "action": {"default_icon": path}}
    found = main.extract_icon_path(manifest, str(root))
    assert main._find_icon_path_on_disk(str(root), manifest) is None
    assert main._extract_icon_blob_for_storage(found, str(root)) == (None, None)
