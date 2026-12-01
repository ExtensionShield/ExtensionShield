"""Paid product retirement and the independent Careers contract."""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from extension_shield.api import main as api
from extension_shield.utils.mode import get_feature_flags, reset_feature_flags_cache


PILOT_ROUTE = "/api/enterprise/pilot-request"
CAREERS_ROUTE = "/api/careers/apply"
APPLICATION = {"full_name": "Synthetic Applicant", "email": "applicant@example.test"}


@pytest.fixture(autouse=True)
def clean_runtime_configuration(monkeypatch):
    """Use real feature flags and prevent mail delivery."""
    for name in (
        "EXTSHIELD_MODE",
        "ENTERPRISE_FORMS_ENABLED",
        "CAREERS_ENABLED",
        "RESEND_API_KEY",
    ):
        monkeypatch.delenv(name, raising=False)
    reset_feature_flags_cache()
    yield
    reset_feature_flags_cache()


@pytest.fixture(name="client")
def make_test_client():
    """Return a test client using the application router."""
    return TestClient(api.app)


def test_retired_page_uses_the_noindex_404(client, monkeypatch, tmp_path):
    """Assert the shipped route manifest makes FastAPI use the missing-page response."""
    public = Path(api.__file__).resolve().parents[3] / "frontend" / "public"
    (tmp_path / "routes-manifest.json").write_bytes((public / "routes-manifest.json").read_bytes())
    (tmp_path / "index.html").write_text("<main>SPA fixture</main>", encoding="utf-8")
    monkeypatch.setattr(api, "STATIC_DIR", tmp_path)
    static, dynamic = api._load_routes_manifest()  # pylint: disable=protected-access
    monkeypatch.setattr(api, "_KNOWN_STATIC", static)
    monkeypatch.setattr(api, "_KNOWN_DYNAMIC", dynamic)

    for route in ("/enterprise", "/enterprise/"):
        response = client.get(route, follow_redirects=False)
        assert response.status_code == 404
        assert response.headers["x-robots-tag"] == "noindex"
    assert client.get("/scan").status_code == 200
    assert client.get("/careers/apply").status_code == 200


@pytest.mark.parametrize("mode", ["oss", "cloud"])
def test_retired_pilot_is_unregistered(client, monkeypatch, mode):
    """Check both HTTP fallback behavior and the public API schema."""
    monkeypatch.setenv("EXTSHIELD_MODE", mode)
    assert client.get(PILOT_ROUTE).status_code == 404
    response = client.post(PILOT_ROUTE, json={"name": "Synthetic", "email": "dev@example.test"})
    assert response.status_code == 405
    assert "POST" not in response.headers.get("allow", "")
    paths = client.get("/openapi.json").json()["paths"]
    assert PILOT_ROUTE not in paths
    assert "post" in paths[CAREERS_ROUTE]
    assert "post" in paths["/api/scan/upload"]


@pytest.mark.parametrize(
    ("mode", "legacy_flag", "careers_flag", "enabled"),
    [
        ("oss", None, None, False),
        ("cloud", None, None, True),
        ("cloud", "false", None, False),
        ("cloud", "false", "true", True),
        ("cloud", "true", "false", False),
        ("oss", "true", None, True),
    ],
)
def test_careers_route_applies_configured_guard(
    client, monkeypatch, *, mode, legacy_flag, careers_flag, enabled
):
    """Careers settings override the legacy default without changing the cloud gate."""
    monkeypatch.setenv("EXTSHIELD_MODE", mode)
    if legacy_flag is not None:
        monkeypatch.setenv("ENTERPRISE_FORMS_ENABLED", legacy_flag)
    if careers_flag is not None:
        monkeypatch.setenv("CAREERS_ENABLED", careers_flag)
    received = []
    monkeypatch.setattr(api, "_send_careers_apply_email", received.append)

    response = client.post(CAREERS_ROUTE, json=APPLICATION)
    if enabled:
        assert response.status_code == 200
        assert response.json()["ok"] is True
        assert len(received) == 1
        assert received[0]["email"] == APPLICATION["email"]
    else:
        assert response.status_code == 501
        assert response.json()["detail"] == {
            "error": "not_implemented",
            "feature": "careers",
            "mode": mode,
        }
        assert not received


def test_legacy_enterprise_mode_keeps_the_cloud_configuration(client, monkeypatch):
    """An existing alias deployment should keep the same feature configuration."""
    monkeypatch.setenv("EXTSHIELD_MODE", "cloud")
    cloud = get_feature_flags()
    reset_feature_flags_cache()
    monkeypatch.setenv("EXTSHIELD_MODE", "enterprise")
    assert get_feature_flags() == cloud
    assert client.get("/health").json()["mode"] == "cloud"


def test_careers_still_limits_submissions(monkeypatch):
    """An enabled Careers form keeps the existing per-client submission limit."""
    monkeypatch.setenv("EXTSHIELD_MODE", "cloud")
    received = []
    monkeypatch.setattr(api, "_send_careers_apply_email", received.append)
    isolated_client = TestClient(api.app, client=("203.0.113.91", 50000))

    for _ in range(5):
        assert isolated_client.post(CAREERS_ROUTE, json=APPLICATION).status_code == 200
    assert isolated_client.post(CAREERS_ROUTE, json=APPLICATION).status_code == 429
    assert len(received) == 5
