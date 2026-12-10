"""/api/recent reads at most RECENT_SCANS_MAX_LIMIT rows per request.

Larger and non-positive values are clamped, not refused, so existing callers
keep working.
"""

import asyncio

import pytest

from extension_shield.api import main


class _RecordingDb:
    def __init__(self):
        self.limits = []

    def get_recent_scans(self, limit=10, search=None, include_all=False):
        self.limits.append(limit)
        return []


@pytest.mark.parametrize(
    "requested, read",
    [(10, 10), (60, 60), (61, 60), (100, 60), (10**9, 60), (0, 1), (-5, 1)],
)
def test_limit_is_clamped(monkeypatch, requested, read):
    fake = _RecordingDb()
    monkeypatch.setattr(main, "db", fake)

    body = asyncio.run(main.get_recent_scans(limit=requested, search=None))

    assert fake.limits == [read]
    assert body["recent"] == []


def test_cap_value():
    assert main.RECENT_SCANS_MAX_LIMIT == 60
