"""The endpoints in the score-field notice send Deprecation, Sunset and Link."""

from email.utils import parsedate_to_datetime

import pytest
from fastapi.testclient import TestClient

from extension_shield.api import deprecation
from extension_shield.api.main import app

AFFECTED = [
    "/api/scan/results/abcdefghijklmnopabcdefghijklmnop",
    "/api/scan/batch-results",
    "/api/recent",
    "/api/recent/",
    "/api/history",
    "/api/history/private",
    "/api/statistics",
    "/api/scan/enforcement_bundle/abcdefghijklmnopabcdefghijklmnop",
    "/api/scan/report/abcdefghijklmnopabcdefghijklmnop",
]
NOT_AFFECTED = ["/health", "/api/scan/status/x", "/api/scan/trigger", "/api/recently", "/api/statistics/x"]


@pytest.mark.parametrize("path", AFFECTED)
def test_notice_endpoints_are_affected(path):
    assert deprecation.is_affected(path)
    assert deprecation.deprecation_headers(path) == deprecation.HEADERS


@pytest.mark.parametrize("path", NOT_AFFECTED)
def test_other_endpoints_are_not(path):
    assert deprecation.deprecation_headers(path) == {}


def test_header_values():
    h = deprecation.HEADERS
    assert h["Deprecation"] == "@1796860800"  # 2026-12-10T00:00:00Z
    assert parsedate_to_datetime(h["Sunset"]) == deprecation.REMOVAL
    assert h["Sunset"] == "Sat, 12 Dec 2026 00:00:00 GMT"
    assert (deprecation.REMOVAL - deprecation.PUBLISHED).days == 2
    assert deprecation.NOTICE_URL in h["Link"] and 'rel="deprecation"' in h["Link"]


def test_responses_carry_the_headers():
    client = TestClient(app)
    r = client.get("/api/statistics")
    assert r.headers["Deprecation"] == deprecation.HEADERS["Deprecation"]
    assert r.headers["Sunset"] == deprecation.HEADERS["Sunset"]
    assert r.headers["Link"] == deprecation.HEADERS["Link"]
    assert "Deprecation" not in client.get("/health").headers
