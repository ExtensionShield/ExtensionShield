"""Regression test for issue #175: the download must send the Chrome version set
by CHROME_VERSION, not a hardcoded stale User-Agent."""

from unittest.mock import patch

from extension_shield.core import store_download


def test_download_user_agent_follows_chrome_version(monkeypatch, tmp_path):
    monkeypatch.setenv("CHROME_VERSION", "140.0.0.0")

    with patch.object(store_download, "safe_get", side_effect=RuntimeError("stop")) as mock_get:
        assert (
            store_download.save_package(
                "abcdefghijklmnopabcdefghijklmnop", "https://clients2.google.com/x", str(tmp_path)
            )
            is None
        )

    sent_ua = mock_get.call_args.kwargs["headers"]["User-Agent"]
    assert "Chrome/140.0.0.0" in sent_ua, f"expected Chrome/140.0.0.0 in User-Agent, got: {sent_ua}"


def test_update_url_carries_the_id_and_chrome_version(monkeypatch):
    monkeypatch.setenv("CHROME_VERSION", "140.0.0.0")
    url = store_download.update_url("abcdefghijklmnopabcdefghijklmnop")
    assert url.startswith("https://clients2.google.com/service/update2/crx?")
    assert "prodversion=140.0.0.0" in url
    assert "x=id%3Dabcdefghijklmnopabcdefghijklmnop%26uc" in url
