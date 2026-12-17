"""A scan names its package's bytes before anything opens the package.

For an upload, a store download and a mirror download, the package step claims
the intake record first. Only then is the archive opened and the container
read. A package that cannot be named, or that changed after it arrived, is
never opened: the scan fails.
"""

import hashlib
import io
import json
import struct
import zipfile
from unittest.mock import patch

import pytest

from extension_shield.core import chrome_stats, intake, store_download
from extension_shield.core.config import get_settings
from extension_shield.utils import artifact_identity
from extension_shield.utils import extension as unpacking
from extension_shield.utils.client_errors import DOWNLOAD_FAILED_MESSAGE
from extension_shield.workflow import nodes
from tests.core.test_intake_hash import Stream
from tests.provider_stub import SAMPLE_MANIFEST, outside_network_refused

EXT = "abcdefghijklmnopabcdefghijklmnop"
STORE_URL = f"https://chromewebstore.google.com/detail/sample/{EXT}"
SERVED_BY = "https://clients2.googleusercontent.com/crx/blobs/sample.crx"


def _package() -> bytes:
    """A small extension, large enough that the store download keeps it."""
    data = io.BytesIO()
    with zipfile.ZipFile(data, "w", zipfile.ZIP_STORED) as archive:
        archive.writestr("manifest.json", json.dumps(SAMPLE_MANIFEST))
        archive.writestr("quillmark_worker.js", "const started = true;\n" * 80)
    return data.getvalue()


PACKAGE = _package()
# The store serves a CRX: a header in front of the same zip. This one is unsigned.
CRX = b"Cr24" + struct.pack("<II", 3, 0) + PACKAGE


def _chunks(body):
    return [body[:700], b"", body[700:]]


def _sha(body):
    return hashlib.sha256(body).hexdigest()


@pytest.fixture(autouse=True)
def storage(tmp_path, monkeypatch):
    monkeypatch.setenv("EXTENSION_STORAGE_PATH", str(tmp_path / "storage"))
    monkeypatch.setenv("CHROMESTATS_API_KEY", "test-key")
    monkeypatch.delenv("CHROMESTATS_API_URL", raising=False)
    get_settings.cache_clear()
    intake._received.clear()
    # Every request in these tests is answered by a stand-in; none may leave.
    with outside_network_refused() as attempts:
        yield tmp_path / "storage"
    assert attempts == []
    intake._received.clear()
    monkeypatch.undo()
    get_settings.cache_clear()


def _upload(tmp_path):
    """The package as the upload route leaves it: saved, with its arrival record."""
    path = tmp_path / "upload.zip"
    path.write_bytes(PACKAGE)
    receiver = intake.Receiver()
    receiver.update(PACKAGE)
    intake.remember(str(path), receiver.record(intake.UPLOAD))
    return nodes.extension_downloader_node(
        {"chrome_extension_path": str(path), "scan_source": "upload"}
    )


def _store(tmp_path):
    response = Stream(_chunks(CRX), url=SERVED_BY)
    with patch.object(store_download, "safe_get", return_value=response):
        return nodes.extension_downloader_node(
            {"chrome_extension_path": STORE_URL, "scan_source": "webstore"}
        )


def _mirror_client():
    details = {"name": "Sample", "version": "1.4.2"}
    return patch.object(chrome_stats.ChromeStatsClient, "details", lambda self, _id: details)


def _mirror(tmp_path):
    with (
        _mirror_client(),
        patch.object(chrome_stats.http_safety, "safe_get", return_value=Stream(_chunks(PACKAGE))),
    ):
        return nodes.chromestats_downloader_node({"chrome_extension_path": EXT})


def _mirror_after_the_store_fails(tmp_path):
    with (
        _mirror_client(),
        patch.object(store_download, "safe_get", side_effect=ConnectionError("store unreachable")),
        patch.object(chrome_stats.http_safety, "safe_get", return_value=Stream(_chunks(PACKAGE))),
    ):
        return nodes.extension_downloader_node(
            {"chrome_extension_path": STORE_URL, "scan_source": "webstore"}
        )


# How a package reaches a scan: what runs, the bytes received, and where from.
WAYS = [
    ("upload", _upload, PACKAGE, "upload", None),
    ("store", _store, CRX, "store", "clients2.googleusercontent.com"),
    ("mirror", _mirror, PACKAGE, "mirror", "chrome-stats.com"),
    ("mirror_fallback", _mirror_after_the_store_fails, PACKAGE, "mirror", "chrome-stats.com"),
]
EVERY_WAY = pytest.mark.parametrize("way, run, body, source, host", WAYS, ids=[w[0] for w in WAYS])


@EVERY_WAY
def test_the_package_step_carries_the_record_made_as_the_bytes_arrived(
    way, run, body, source, host, tmp_path
):
    command = run(tmp_path)

    assert command.goto == nodes.MANIFEST_PARSER_NODE
    assert command.update["intake"] == {
        "subject_id": f"sha256:{_sha(body)}",
        "sha256": _sha(body),
        "size_bytes": len(body),
        "source": source,
        "host": host,
        "hashed": "on_arrival",
    }
    # What is read from the package afterwards describes the same bytes.
    identity = command.update["artifact_identity"]
    assert identity["file_sha256"] == _sha(body)
    assert identity["container"] == ("crx3" if body is CRX else "zip")
    assert identity["payload_sha256"] == _sha(PACKAGE)
    assert identity["artifact_id"] == command.update["intake"]["subject_id"]
    assert intake._received == {}


@EVERY_WAY
def test_the_bytes_are_named_before_anything_opens_the_package(
    way, run, body, source, host, tmp_path
):
    seen = []

    def watched(name, real):
        def call(*args, **kwargs):
            seen.append(name)
            return real(*args, **kwargs)

        return call

    with (
        patch.object(intake, "claim", watched("named", intake.claim)),
        patch.object(unpacking, "_crx_zip_offset", watched("opened", unpacking._crx_zip_offset)),
        patch.object(zipfile, "ZipFile", watched("opened", zipfile.ZipFile)),
        patch.object(
            artifact_identity,
            "identify_artifact",
            watched("identified", artifact_identity.identify_artifact),
        ),
    ):
        command = run(tmp_path)

    assert command.goto == nodes.MANIFEST_PARSER_NODE
    assert seen[0] == "named" and seen.count("named") == 1
    assert "opened" in seen and seen[-1] == "identified"


@EVERY_WAY
def test_the_hash_is_complete_when_the_archive_cannot_be_opened(
    way, run, body, source, host, tmp_path
):
    def broken(*_args, **_kwargs):
        raise zipfile.BadZipFile("the archive opener was reached")

    with patch.object(zipfile, "ZipFile", broken):
        command = run(tmp_path)

    # The scan fails, and it still says exactly which bytes it was given.
    assert command.goto == nodes.CLEANUP_NODE
    assert (command.update["status"], command.update["error"]) == (
        nodes.FAILED,
        DOWNLOAD_FAILED_MESSAGE,
    )
    assert command.update["intake"]["sha256"] == _sha(body)
    assert command.update["intake"]["source"] == source


@EVERY_WAY
def test_a_package_that_cannot_be_named_is_never_opened(way, run, body, source, host, tmp_path):
    def unreadable(_path):
        raise intake.IntakeError("the package could not be read: PermissionError")

    with (
        patch.object(intake, "_hash_file", unreadable),
        patch.object(nodes, "extract_extension_crx") as opened,
        patch.object(artifact_identity, "identify_artifact") as identified,
    ):
        command = run(tmp_path)

    assert command.goto == nodes.CLEANUP_NODE
    assert (command.update["status"], command.update["error"]) == (
        nodes.FAILED,
        DOWNLOAD_FAILED_MESSAGE,
    )
    assert command.update["intake"] is None
    opened.assert_not_called()
    identified.assert_not_called()


@EVERY_WAY
def test_a_package_that_changed_after_it_arrived_is_never_opened(
    way, run, body, source, host, tmp_path
):
    claim = intake.claim

    def changed_first(path, claimed_source):
        with open(path, "ab") as handle:
            handle.write(b"added after arrival")
        return claim(path, claimed_source)

    with (
        patch.object(intake, "claim", changed_first),
        patch.object(nodes, "extract_extension_crx") as opened,
    ):
        command = run(tmp_path)

    assert command.goto == nodes.CLEANUP_NODE
    assert command.update["status"] == nodes.FAILED
    assert command.update["intake"] is None
    opened.assert_not_called()


def test_a_local_package_nobody_saw_arrive_is_named_from_the_file(tmp_path):
    path = tmp_path / "local.zip"
    path.write_bytes(PACKAGE)

    command = nodes.extension_downloader_node({"chrome_extension_path": str(path)})

    assert command.update["intake"] == intake.record(
        _sha(PACKAGE), len(PACKAGE), "local_file", None, "at_rest"
    )
    assert command.update["artifact_identity"]["file_sha256"] == _sha(PACKAGE)


def test_what_is_read_from_a_package_that_changed_is_not_recorded(tmp_path):
    path = tmp_path / "local.zip"
    path.write_bytes(PACKAGE)
    received = intake.claim(str(path), intake.LOCAL_FILE)
    assert nodes._artifact_identity(str(path), received)["file_sha256"] == _sha(PACKAGE)

    path.write_bytes(PACKAGE + b"!")

    assert nodes._artifact_identity(str(path), received) is None


def test_the_decision_is_about_the_bytes_intake_named():
    """The facts the decision is stored with name the intake subject."""
    from extension_shield.workflow.governance_nodes import governance_node
    from tests.scoring.test_evidence_bundles import REVIEW_STATE

    named = f"sha256:{'1' * 64}"
    state = {
        **REVIEW_STATE,
        "intake": {"subject_id": named, "sha256": "1" * 64},
        "artifact_identity": {"artifact_id": f"sha256:{'2' * 64}"},
    }
    before = governance_node({**REVIEW_STATE, "artifact_identity": {"artifact_id": named}})
    after = governance_node(state)

    assert after.update["governance_bundle"]["facts"]["artifact_hash"] == named
    assert before.update["governance_bundle"]["facts"]["artifact_hash"] == named
    assert (
        after.update["governance_bundle"]["decision"]
        == before.update["governance_bundle"]["decision"]
    )
    assert after.update["governance_verdict"] == before.update["governance_verdict"]
