"""Regression tests for #110: a streamed chrome-stats.com package must be capped.

``safe_get(stream=True)`` can only pre-check a Content-Length header, so a server
that omits it forced the caller to discover the size while reading. ``download``
used to write that body with no cap, allowing an unbounded download to disk.
It now writes through ``http_safety.write_limited``, which counts bytes as it
reads, so a headerless stream is bounded too.
"""

from types import SimpleNamespace
from unittest.mock import patch

from extension_shield.core import chrome_stats


class _StreamResp:
    """A fake streamed response with no Content-Length header."""

    def __init__(self, chunks):
        self._chunks = list(chunks)
        self.headers = {}
        self.closed = False

    def raise_for_status(self):
        pass

    def iter_content(self, chunk_size=8192):
        yield from self._chunks

    def close(self):
        self.closed = True


def _make_client(monkeypatch):
    monkeypatch.setenv("CHROMESTATS_API_KEY", "test-key")
    client = chrome_stats.ChromeStatsClient()
    # The detail lookup is a separate request; the download path is what #110 is about.
    monkeypatch.setattr(client, "details", lambda _id: {"name": "Pack", "version": "1.2.3"})
    return client


def _fake_settings(tmp_path):
    return SimpleNamespace(extension_storage_path=str(tmp_path))


def test_headerless_stream_over_cap_is_discarded_and_removed(monkeypatch, tmp_path):
    monkeypatch.setattr(chrome_stats, "max_package_bytes", lambda: 2 * 1024 * 1024)
    client = _make_client(monkeypatch)
    one_mb = b"A" * (1024 * 1024)
    resp = _StreamResp([one_mb, one_mb, one_mb, one_mb])  # 4 MB > 2 MB cap, no Content-Length

    with (
        patch.object(chrome_stats.http_safety, "safe_get", return_value=resp),
        patch.object(chrome_stats, "get_settings", lambda: _fake_settings(tmp_path)),
    ):
        path, metadata = client.download("abcdefghijklmnopabcdefghijklmnop", file_format="ZIP")

    assert (path, metadata) == (None, None)
    assert list(tmp_path.iterdir()) == [], "the oversized partial file is removed"
    assert resp.closed, "the response is closed when the download stops early"


def test_headerless_stream_under_cap_is_saved(monkeypatch, tmp_path):
    monkeypatch.setattr(chrome_stats, "max_package_bytes", lambda: 2 * 1024 * 1024)
    client = _make_client(monkeypatch)
    body = b"A" * 1024 + b"B" * 1024
    resp = _StreamResp([b"A" * 1024, b"B" * 1024])  # tiny, no Content-Length

    with (
        patch.object(chrome_stats.http_safety, "safe_get", return_value=resp),
        patch.object(chrome_stats, "get_settings", lambda: _fake_settings(tmp_path)),
    ):
        path, metadata = client.download("abcdefghijklmnopabcdefghijklmnop", file_format="ZIP")

    assert resp.closed, "the response is closed after a saved download"
    assert path is not None and metadata is not None
    assert metadata["file_size"] == len(body)
    with open(path, "rb") as handle:
        assert handle.read() == body
