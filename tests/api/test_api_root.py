"""The /api index points at documentation that exists."""

from fastapi.testclient import TestClient

from extension_shield.api import main as api


def test_api_root_links_to_the_readme():
    body = TestClient(api.app).get("/api").json()
    assert body["docs"] == "https://github.com/ExtensionShield/ExtensionShield#readme"
