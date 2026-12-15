"""
410 Gone and noindex for the SPA catch-all.

/debug/theme was public and indexable. App, account and report pages only got
a robots meta tag after JavaScript ran. The server now answers both itself,
from routing-manifest.json (built from web/content/routing/redirects.js).
"""

import json
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from extension_shield.api import main as api_main
from extension_shield.api.main import app


@pytest.fixture
def client(tmp_path, monkeypatch):
    (tmp_path / "index.html").write_text("<!doctype html><title>app</title>", encoding="utf-8")
    monkeypatch.setattr(api_main, "STATIC_DIR", tmp_path)
    monkeypatch.setattr(api_main, "_KNOWN_STATIC", {"/scan", "/settings", "/careers/apply", "/scan/history", "/auth/callback"})
    monkeypatch.setattr(api_main, "_KNOWN_DYNAMIC", [__import__("re").compile(r"^\/scan\/results\/[^/]+\/?$")])
    monkeypatch.setattr(api_main, "_REDIRECTS", {})
    monkeypatch.setattr(api_main, "_GONE", frozenset({"/debug/theme"}))
    monkeypatch.setattr(api_main, "_NOINDEX", ("/auth", "/settings", "/scan/history", "/scan/results", "/careers/apply"))
    test_client = TestClient(app, follow_redirects=False)
    test_client.app_static_dir = tmp_path
    return test_client


@pytest.mark.parametrize("path", ["/debug/theme", "/debug/theme/", "/debug/theme?x=1"])
def test_gone_page_returns_410_with_noindex(client, path):
    response = client.get(path)
    assert response.status_code == 410
    assert response.headers["x-robots-tag"] == "noindex"
    assert "removed" in response.text


@pytest.mark.parametrize("path", ["/settings", "/careers/apply", "/scan/history", "/auth/callback", "/scan/results/abc123"])
def test_app_pages_send_noindex_header(client, path):
    response = client.get(path)
    assert response.status_code == 200
    assert response.headers.get("x-robots-tag") == "noindex"


def test_public_pages_stay_indexable(client):
    response = client.get("/scan")
    assert response.status_code == 200
    assert "x-robots-tag" not in response.headers


def test_prefix_match_is_by_path_segment(client, monkeypatch):
    monkeypatch.setattr(api_main, "_KNOWN_STATIC", {"/settingsx"})
    assert "x-robots-tag" not in client.get("/settingsx").headers


class TestLoadRoutingRules:
    def _load(self, tmp_path, monkeypatch, payload):
        (tmp_path / "routing-manifest.json").write_text(
            payload if isinstance(payload, str) else json.dumps(payload), encoding="utf-8"
        )
        monkeypatch.setattr(api_main, "STATIC_DIR", tmp_path)
        return api_main._load_routing_rules()

    def test_missing_file_is_empty(self, tmp_path, monkeypatch):
        monkeypatch.setattr(api_main, "STATIC_DIR", tmp_path)
        assert api_main._load_routing_rules() == (frozenset(), ())

    def test_malformed_file_is_empty(self, tmp_path, monkeypatch):
        assert self._load(tmp_path, monkeypatch, "{nope") == (frozenset(), ())

    def test_normalises_and_skips_junk(self, tmp_path, monkeypatch):
        gone, noindex = self._load(
            tmp_path, monkeypatch, {"gone": ["/debug/theme/", 3, "", "/"], "noindex": ["auth/", None, "/settings"]}
        )
        assert gone == frozenset({"/debug/theme"})
        assert noindex == ("/auth", "/settings")


def test_shipped_manifest_matches_the_rules():
    manifest = Path(__file__).resolve().parents[2] / "frontend" / "public" / "routing-manifest.json"
    if not manifest.is_file():
        pytest.skip("routing-manifest.json not generated (run npm run generate:sitemap)")
    data = json.loads(manifest.read_text(encoding="utf-8"))
    assert "/debug/theme" in data["gone"]
    assert data["redirects"]["/open-source/gsoc"] == "/gsoc/ideas"
    assert data["redirects"]["/gsoc/community"] == "/community"
    for path in ["/auth", "/settings", "/scan/history", "/scan/results", "/scanner/progress", "/scanner/results", "/reports", "/careers/apply"]:
        assert path in data["noindex"]


@pytest.mark.parametrize("path", ["/scanner/progress/abc123", "/scanner/results/abc123", "/scan/progress/abc123"])
def test_old_report_links_send_noindex_from_the_shipped_manifest(client, monkeypatch, path):
    manifest_dir = Path(__file__).resolve().parents[2] / "frontend" / "public"
    if not (manifest_dir / "routing-manifest.json").is_file():
        pytest.skip("routing-manifest.json not generated (run npm run generate:sitemap)")
    monkeypatch.setattr(api_main, "STATIC_DIR", manifest_dir)
    _, noindex = api_main._load_routing_rules()
    monkeypatch.setattr(api_main, "STATIC_DIR", client.app_static_dir)
    monkeypatch.setattr(api_main, "_NOINDEX", noindex)
    monkeypatch.setattr(
        api_main, "_KNOWN_DYNAMIC", [__import__("re").compile(r"^/scan(ner)?/(progress|results)/[^/]+/?$")]
    )
    response = client.get(path)
    assert response.status_code == 200
    assert response.headers.get("x-robots-tag") == "noindex"
