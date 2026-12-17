"""A package's bytes are hashed as they are received, before anything opens them.

A download is hashed while it is written. One that is cut off or passes its
size limit leaves no file. The scan that opens a package first claims it: the
saved file must still be the bytes that were received.
"""

import hashlib
import os
from types import SimpleNamespace
from unittest.mock import patch

import pytest

from extension_shield.core import chrome_stats, intake, store_download

EXT = "abcdefghijklmnopabcdefghijklmnop"
BODY = [b"PK\x03\x04", b"a" * 5000, b"", b"tail-of-the-package"]
SHA = hashlib.sha256(b"".join(BODY)).hexdigest()
SIZE = sum(len(chunk) for chunk in BODY)


class Stream:
    """A streamed response. ``fail_after`` cuts it off after that many chunks."""

    def __init__(self, chunks=BODY, fail_after=None, url=None, content_type="application/zip"):
        self._chunks = list(chunks)
        self._fail_after = fail_after
        self.headers = {"content-type": content_type}
        self.url = url
        self.closed = False

    def raise_for_status(self):
        pass

    def iter_content(self, chunk_size=8192):
        for index, chunk in enumerate(self._chunks):
            if self._fail_after is not None and index >= self._fail_after:
                raise ConnectionError("the connection was cut off")
            yield chunk

    def close(self):
        self.closed = True


@pytest.fixture(autouse=True)
def _nothing_remembered():
    intake._received.clear()
    yield
    intake._received.clear()


# --- receiving ---------------------------------------------------------------------


def test_a_download_is_hashed_as_it_is_written(tmp_path):
    path = tmp_path / "package.crx"

    received = intake.receive(Stream(), str(path), 10_000, source=intake.STORE, host="example.test")

    assert path.read_bytes() == b"".join(BODY)
    assert received == {
        "subject_id": f"sha256:{SHA}",
        "sha256": SHA,
        "size_bytes": SIZE,
        "source": "store",
        "host": "example.test",
        "hashed": "on_arrival",
    }


def test_the_hash_is_complete_without_reading_the_saved_file(tmp_path):
    path = tmp_path / "package.crx"

    with patch.object(intake, "_hash_file", side_effect=AssertionError("the file was read back")):
        received = intake.receive(Stream(), str(path), 10_000, source=intake.MIRROR)

    assert received["sha256"] == SHA


def test_a_stream_that_is_cut_off_leaves_no_file(tmp_path):
    path = tmp_path / "package.crx"

    with pytest.raises(ConnectionError):
        intake.receive(Stream(fail_after=2), str(path), 10_000, source=intake.STORE)

    assert list(tmp_path.iterdir()) == []
    assert intake._received == {}


def test_a_stream_over_its_limit_leaves_no_file(tmp_path):
    path = tmp_path / "package.crx"

    with pytest.raises(intake.TooLarge):
        intake.receive(Stream(), str(path), SIZE - 1, source=intake.STORE)

    assert list(tmp_path.iterdir()) == []
    assert intake._received == {}


def test_a_receiver_hashes_what_it_is_handed():
    receiver = intake.Receiver()
    for chunk in BODY:
        receiver.update(chunk)

    assert receiver.record(intake.UPLOAD) == intake.record(SHA, SIZE, "upload", None, "on_arrival")


def test_a_record_takes_only_known_words():
    with pytest.raises(ValueError):
        intake.record(SHA, SIZE, "somewhere", None, intake.ON_ARRIVAL)
    with pytest.raises(ValueError):
        intake.record(SHA, SIZE, intake.STORE, None, "later")


# --- claiming ----------------------------------------------------------------------


def test_a_claim_returns_the_record_made_on_arrival(tmp_path):
    path = tmp_path / "package.crx"
    received = intake.receive(Stream(), str(path), 10_000, source=intake.STORE)

    assert intake.claim(str(path), intake.LOCAL_FILE) is received
    # Claimed once: a second scan of the same file names it from the file.
    assert intake.claim(str(path), intake.LOCAL_FILE)["hashed"] == "at_rest"


def test_a_file_not_seen_arriving_is_named_from_the_file(tmp_path):
    path = tmp_path / "package.zip"
    path.write_bytes(b"".join(BODY))

    assert intake.claim(str(path), intake.LOCAL_FILE) == intake.record(
        SHA, SIZE, "local_file", None, "at_rest"
    )


@pytest.mark.parametrize("change", ["appended", "replaced", "emptied"])
def test_a_file_that_changed_after_it_arrived_is_refused(tmp_path, change):
    path = tmp_path / "package.crx"
    intake.receive(Stream(), str(path), 10_000, source=intake.STORE)
    body = path.read_bytes()
    path.write_bytes(
        {"appended": body + b"!", "replaced": b"x" * len(body), "emptied": b""}[change]
    )

    with pytest.raises(intake.Changed):
        intake.claim(str(path), intake.STORE)


def test_a_file_that_cannot_be_read_is_refused(tmp_path):
    with pytest.raises(intake.IntakeError) as refused:
        intake.claim(str(tmp_path / "missing.crx"), intake.STORE)

    # The reason names the kind of failure, never the path.
    assert str(tmp_path) not in str(refused.value)


def test_the_same_file_is_found_by_any_spelling_of_its_path(tmp_path):
    path = tmp_path / "package.crx"
    received = intake.receive(Stream(), str(path), 10_000, source=intake.STORE)

    assert intake.claim(os.path.join(str(tmp_path), ".", "package.crx"), intake.STORE) is received


def test_unclaimed_records_are_bounded(tmp_path):
    for number in range(intake._KEEP + 20):
        intake.remember(
            str(tmp_path / f"{number}.crx"), intake.record(SHA, SIZE, "store", None, "on_arrival")
        )

    assert len(intake._received) == intake._KEEP
    assert os.path.realpath(tmp_path / "0.crx") not in intake._received


# --- the two downloads -------------------------------------------------------------


def _saved(tmp_path, response):
    with patch.object(store_download, "safe_get", return_value=response):
        return store_download.save_package(EXT, "https://clients2.google.com/x", str(tmp_path))


def test_a_store_download_is_hashed_on_arrival_and_names_the_host_that_served_it(tmp_path):
    body = [b"Cr24" + b"\x00" * 2000]
    served = "https://clients2.googleusercontent.com/crx/blobs/package.crx"

    saved = _saved(tmp_path, Stream(body, url=served))

    digest = hashlib.sha256(body[0]).hexdigest()
    assert saved["file_hash"] == digest and saved["file_size"] == len(body[0])
    assert intake.claim(saved["file_path"], intake.LOCAL_FILE) == intake.record(
        digest, len(body[0]), "store", "clients2.googleusercontent.com", "on_arrival"
    )


def test_a_store_download_that_is_cut_off_leaves_no_file(tmp_path):
    assert _saved(tmp_path, Stream([b"Cr24" + b"\x00" * 2000, b"more"], fail_after=1)) is None

    assert list(tmp_path.iterdir()) == []
    assert intake._received == {}


def test_a_store_download_over_the_limit_leaves_no_file(tmp_path, monkeypatch):
    monkeypatch.setenv("MAX_CRX_BYTES", "1500")

    assert _saved(tmp_path, Stream([b"Cr24" + b"\x00" * 2000])) is None

    assert list(tmp_path.iterdir()) == []
    assert intake._received == {}


def test_an_answer_too_small_to_be_a_package_is_discarded_and_forgotten(tmp_path):
    assert _saved(tmp_path, Stream([b"tiny"])) is None

    assert list(tmp_path.iterdir()) == []
    assert intake._received == {}


def _mirror(monkeypatch, tmp_path, response):
    monkeypatch.setenv("CHROMESTATS_API_KEY", "test-key")
    monkeypatch.delenv("CHROMESTATS_API_URL", raising=False)
    client = chrome_stats.ChromeStatsClient()
    monkeypatch.setattr(client, "details", lambda _id: {"name": "Pack", "version": "1.2.3"})
    settings = SimpleNamespace(extension_storage_path=str(tmp_path))
    with (
        patch.object(chrome_stats.http_safety, "safe_get", return_value=response),
        patch.object(chrome_stats, "get_settings", lambda: settings),
    ):
        return client.download(EXT, file_format="ZIP")


def test_a_mirror_download_is_hashed_on_arrival(monkeypatch, tmp_path):
    path, metadata = _mirror(monkeypatch, tmp_path, Stream())

    assert metadata["file_size"] == SIZE
    assert intake.claim(path, intake.LOCAL_FILE) == intake.record(
        SHA, SIZE, "mirror", "chrome-stats.com", "on_arrival"
    )


def test_a_mirror_download_that_is_cut_off_leaves_no_file(monkeypatch, tmp_path):
    response = Stream(fail_after=2)

    assert _mirror(monkeypatch, tmp_path, response) == (None, None)

    assert list(tmp_path.iterdir()) == []
    assert intake._received == {} and response.closed
