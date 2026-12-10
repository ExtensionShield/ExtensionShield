"""Regression test for issue #175: the downloader must send the same Chrome version
as the one configured by CHROME_VERSION, not a hardcoded stale User-Agent."""

from unittest.mock import patch

from extension_shield.core import extension_downloader


def test_download_user_agent_follows_chrome_version(monkeypatch, tmp_path):
    monkeypatch.setenv("CHROME_VERSION", "140.0.0.0")
    downloader = extension_downloader.ExtensionDownloader.__new__(
        extension_downloader.ExtensionDownloader
    )
    downloader.extension_storage_path = str(tmp_path)

    with patch.object(
        extension_downloader, "safe_get", side_effect=RuntimeError("stop")
    ) as mock_get:
        assert (
            downloader._download(
                "abcdefghijklmnopabcdefghijklmnop", "https://clients2.google.com/x"
            )
            is None
        )

    sent_ua = mock_get.call_args.kwargs["headers"]["User-Agent"]
    assert "Chrome/140.0.0.0" in sent_ua, f"expected Chrome/140.0.0.0 in User-Agent, got: {sent_ua}"
