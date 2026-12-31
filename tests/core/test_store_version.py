"""The store is asked for an extension's newest version. The answer is kept for a while."""

import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timedelta, timezone
from types import SimpleNamespace

import pytest
import requests

from extension_shield.core import store_version
from extension_shield.core.store_download import update_url

EXTENSION_ID = "a" * 32
SCANNED_AT = datetime(2026, 12, 1, tzinfo=timezone.utc)


def _answer(version="2.0", extension_id=EXTENSION_ID, status=200, start=""):
    """An update answer as Chrome's documentation describes it."""
    body = (
        "<?xml version='1.0' encoding='UTF-8'?>" + start +
        "<gupdate xmlns='http://www.google.com/update2/response' protocol='2.0'>"
        f"<app appid='{extension_id}'>"
        f"<updatecheck codebase='https://example.invalid/package.crx' version='{version}' />"
        "</app></gupdate>"
    )
    return SimpleNamespace(status_code=status, content=body.encode())


@pytest.fixture
def store(monkeypatch):
    """A stand-in for the store, and a clock that the test can move."""
    fake = SimpleNamespace(answer=_answer(), asked=[], now=datetime(2026, 12, 29, tzinfo=timezone.utc))

    def ask(url, **options):
        fake.asked.append((url, options))
        if isinstance(fake.answer, Exception):
            raise fake.answer
        return fake.answer

    monkeypatch.setattr(store_version, "safe_get", ask)
    monkeypatch.setattr(store_version, "_kept", {})
    monkeypatch.setattr(store_version, "datetime", SimpleNamespace(now=lambda _zone: fake.now))
    return fake


def _newer(version="1.0", extension_id=EXTENSION_ID, scanned_at=SCANNED_AT):
    return store_version.has_newer_version(extension_id, version, scanned_at)


@pytest.mark.parametrize("scanned, newest, newer", [
    ("1.0", "2.0", True),
    ("1.9", "1.10", True),
    ("1.2.3", "1.2.3.1", True),
    ("2026.1229.1", "2026.1229.2", True),
    ("2.0", "2.0", False),
    ("2.0", "2.0.0.0", False),
    ("2.0", "1.9.9", False),
    ("1.10", "1.9", False),
])
def test_versions_are_compared_as_numbers(store, scanned, newest, newer):
    store.answer = _answer(newest)
    assert _newer(scanned) is newer


def test_only_the_update_service_is_asked_and_nothing_is_downloaded(store):
    assert _newer()
    [(url, options)] = store.asked
    assert url.startswith("https://clients2.google.com/service/update2/crx?response=updatecheck&")
    assert f"x=id%3D{EXTENSION_ID}%26uc" in url
    assert options["allowed_hosts"] == {"clients2.google.com"}
    assert options["allow_redirects"] is False
    assert options["max_bytes"] <= 64 * 1024
    # The person waits for this answer. The extension gives up after 20 seconds.
    assert sum(options["timeout"]) < 10


def test_the_download_still_asks_for_the_package():
    assert "/crx?response=redirect&" in update_url(EXTENSION_ID)


@pytest.mark.parametrize("answer", [
    _answer(status=404),
    _answer(status=302),
    _answer(extension_id="b" * 32),
    _answer(version=""),
    _answer(version="2.x"),
    _answer(version="1.2.3.4.5"),
    _answer(start="<!DOCTYPE gupdate>"),
    SimpleNamespace(status_code=200, content=b""),
    SimpleNamespace(status_code=200, content=b"<html>not an update answer"),
    SimpleNamespace(status_code=200, content=b"<gupdate/>"),
    requests.ConnectTimeout("no answer"),
    ValueError("Response too large"),
])
def test_without_a_clear_answer_there_is_no_newer_version(store, answer):
    store.answer = answer
    assert _newer() is False


@pytest.mark.parametrize("version", [None, "", "unknown", 2, "1.0-beta"])
def test_a_report_without_a_version_number_asks_nothing(store, version):
    assert _newer(version) is False
    assert store.asked == []


def test_a_report_without_a_time_is_scanned_again(store):
    assert _newer(scanned_at=None) is True


@pytest.mark.parametrize("answer, kept_for", [
    (_answer(), store_version.KEEP_ANSWER),
    (requests.ConnectTimeout("no answer"), store_version.KEEP_NO_ANSWER),
])
def test_the_store_is_asked_again_only_after_a_while(store, answer, kept_for):
    store.answer = answer
    first = _newer()
    store.now += kept_for - timedelta(seconds=1)
    assert _newer() is first
    assert len(store.asked) == 1
    store.now += timedelta(seconds=1)
    assert _newer() is first
    assert len(store.asked) == 2


def test_requests_at_the_same_time_ask_once(store, monkeypatch):
    inside, go_on = threading.Event(), threading.Event()
    ask = store_version.safe_get

    def slow(url, **options):
        inside.set()
        assert go_on.wait(5)
        return ask(url, **options)

    monkeypatch.setattr(store_version, "safe_get", slow)
    with ThreadPoolExecutor(max_workers=1) as pool:
        first = pool.submit(_newer)
        assert inside.wait(5)
        assert _newer() is False
        go_on.set()
        assert first.result(timeout=5) is True
    assert len(store.asked) == 1
    assert _newer() is True


def test_a_scan_that_got_an_older_package_is_repeated_after_a_day(store):
    assert _newer() is True
    scanned_at = store.now + timedelta(minutes=1)
    for _hour in range(24):
        assert _newer(scanned_at=scanned_at) is False
        store.now += timedelta(hours=1)
    store.now += timedelta(hours=1)
    assert _newer(scanned_at=scanned_at) is True


def test_a_version_named_after_the_scan_does_not_wait(store):
    assert _newer() is True
    scanned_at = store.now + timedelta(minutes=1)
    store.now += store_version.KEEP_ANSWER
    store.answer = _answer("2.1")
    assert _newer(scanned_at=scanned_at) is True


@pytest.mark.parametrize("between", [_answer("1.0"), requests.ConnectTimeout("no answer")])
def test_a_version_named_once_more_is_not_a_new_one(store, between):
    assert _newer() is True
    scanned_at = store.now + timedelta(minutes=1)
    for answer in (between, _answer("2.0")):
        store.now += store_version.KEEP_ANSWER
        store.answer = answer
        assert _newer(scanned_at=scanned_at) is False
    assert len(store.asked) == 3


def test_only_so_many_answers_are_kept(store, monkeypatch):
    monkeypatch.setattr(store_version, "MAX_KEPT", 2)
    for letter in "abc":
        store.answer = _answer(extension_id=letter * 32)
        assert _newer(extension_id=letter * 32) is True
    assert list(store_version._kept) == ["b" * 32, "c" * 32]
