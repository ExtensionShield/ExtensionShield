"""History pages read at most HISTORY_MAX_LIMIT rows per request, clamped."""

import asyncio
from types import SimpleNamespace

import pytest

from extension_shield.api import main


class _RecordingDb:
    def __init__(self):
        self.calls = []

    def get_user_scan_history(self, user_id, limit=50, private_only=False):
        self.calls.append((limit, private_only))
        return []

    def get_scan_history(self, limit=50):
        self.calls.append((limit, None))
        return []


def _request(user_id="user-1"):
    return SimpleNamespace(state=SimpleNamespace(user_id=user_id))


CASES = [(50, 50), (100, 100), (101, 100), (10**9, 100), (0, 1), (-3, 1)]


@pytest.mark.parametrize("requested, read", CASES)
def test_history_limit_is_clamped(monkeypatch, requested, read):
    fake = _RecordingDb()
    monkeypatch.setattr(main, "db", fake)

    asyncio.run(main.get_history(_request(), limit=requested))

    assert fake.calls == [(read, False)]


@pytest.mark.parametrize("requested, read", CASES)
def test_local_history_without_sign_in_is_clamped(monkeypatch, requested, read):
    fake = _RecordingDb()
    monkeypatch.setattr(main, "db", fake)

    asyncio.run(main.get_history(_request(user_id=None), limit=requested))

    assert fake.calls == [(read, None)]


@pytest.mark.parametrize("requested, read", CASES)
def test_private_history_limit_is_clamped(monkeypatch, requested, read):
    fake = _RecordingDb()
    monkeypatch.setattr(main, "db", fake)

    asyncio.run(main.get_private_history(_request(), limit=requested))

    assert fake.calls == [(read, True)]


def test_cap_value():
    assert main.HISTORY_MAX_LIMIT == 100
