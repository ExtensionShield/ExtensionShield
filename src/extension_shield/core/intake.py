"""The bytes a scan is about, hashed as they are received.

A scan's subject is the exact package it was given. Intake names it: the
SHA-256 and size of the bytes, where they came from, and whether they were
hashed as they arrived or from the saved file. A download and an upload are
hashed while their bytes arrive. Before anything opens the package, the scan
claims the saved file: the file is hashed again and must still be those bytes.

Nothing here opens the package. Its container and signature are read later
(utils/artifact_identity.py) and describe the subject; they do not name it.
Nothing that decides reads the record.
"""

import hashlib
import logging
import os
import threading
from collections import OrderedDict
from typing import Any, Dict, Optional, Tuple

from extension_shield.utils import http_safety

logger = logging.getLogger(__name__)

# Where the bytes came from.
STORE = "store"
MIRROR = "mirror"
UPLOAD = "upload"
LOCAL_FILE = "local_file"
SOURCES = (STORE, MIRROR, UPLOAD, LOCAL_FILE)

# When they were hashed.
ON_ARRIVAL = "on_arrival"
AT_REST = "at_rest"

_CHUNK_BYTES = 1 << 16
# Records of packages received and not yet claimed by a scan.
_KEEP = 512
_received: "OrderedDict[str, Dict[str, Any]]" = OrderedDict()
_lock = threading.Lock()


class IntakeError(Exception):
    """The package's bytes could not be named, so no scan of them may start."""


class TooLarge(IntakeError, ValueError):
    """The body passed its size limit; nothing of it is kept."""


class Changed(IntakeError):
    """The saved file is no longer the bytes that were received."""


def record(sha256: str, size_bytes: int, source: str, host: Optional[str], hashed: str) -> Dict:
    """One intake record as it is stored."""
    if source not in SOURCES or hashed not in (ON_ARRIVAL, AT_REST):
        raise ValueError(f"unknown source {source!r} or hashing point {hashed!r}")
    return {
        "subject_id": f"sha256:{sha256}",
        "sha256": sha256,
        "size_bytes": size_bytes,
        "source": source,
        "host": host,
        "hashed": hashed,
    }


class Receiver:
    """Hashes and counts bytes as they are handed over."""

    def __init__(self) -> None:
        self._digest = hashlib.sha256()
        self.size_bytes = 0

    def update(self, chunk: bytes) -> None:
        """Take the next bytes, in the order they arrived."""
        self._digest.update(chunk)
        self.size_bytes += len(chunk)

    def record(self, source: str, host: Optional[str] = None) -> Dict:
        """The intake record of everything handed over so far."""
        return record(self._digest.hexdigest(), self.size_bytes, source, host, ON_ARRIVAL)


class _Hashed:
    """A streamed response whose body is hashed as it is read."""

    def __init__(self, response: Any) -> None:
        self._response = response
        self.receiver = Receiver()

    def iter_content(self, chunk_size: int = 8192):
        """The body's chunks, each hashed before it is passed on."""
        for chunk in self._response.iter_content(chunk_size=chunk_size):
            if chunk:
                self.receiver.update(chunk)
            yield chunk


def receive(
    response: Any,
    path: str,
    max_bytes: int,
    *,
    source: str,
    host: Optional[str] = None,
    chunk_size: int = 8192,
) -> Dict:
    """Save a streamed body to ``path``, hashing it as it arrives.

    Raises when the stream is cut off or passes ``max_bytes``; no partial file is
    left either way. The record is remembered for the scan that claims ``path``.
    """
    body = _Hashed(response)
    try:
        whole = http_safety.write_limited(body, path, max_bytes, chunk_size=chunk_size)
    except BaseException:
        _remove(path)
        raise
    if not whole:
        _remove(path)
        raise TooLarge(f"package is over {max_bytes} bytes")
    received = body.receiver.record(source, host)
    remember(path, received)
    return received


def remember(path: str, received: Dict) -> None:
    """Keep the record of bytes saved at ``path`` until a scan claims them."""
    with _lock:
        _received[_key(path)] = received
        _received.move_to_end(_key(path))
        while len(_received) > _KEEP:
            _received.popitem(last=False)


def forget(path: str) -> None:
    """Drop the record for ``path``; the file was discarded."""
    with _lock:
        _received.pop(_key(path), None)


def claim(path: str, source: str) -> Dict:
    """The intake record of the package at ``path``, for the scan about to open it.

    The file is hashed now. If its bytes were hashed on arrival, both must agree,
    or the file changed after it was received (``Changed``). A file that was not
    seen arriving is named from this hash, with ``source``. A file that cannot
    be read raises ``IntakeError``.
    """
    sha256, size_bytes = _hash_file(path)
    with _lock:
        received = _received.pop(_key(path), None)
    if received is None:
        return record(sha256, size_bytes, source, None, AT_REST)
    if (received["sha256"], received["size_bytes"]) != (sha256, size_bytes):
        raise Changed("the saved package is not the bytes that were received")
    return received


def _hash_file(path: str) -> Tuple[str, int]:
    digest = hashlib.sha256()
    size = 0
    try:
        with open(path, "rb") as handle:
            for chunk in iter(lambda: handle.read(_CHUNK_BYTES), b""):
                digest.update(chunk)
                size += len(chunk)
    except OSError as exc:
        raise IntakeError(f"the package could not be read: {type(exc).__name__}") from exc
    return digest.hexdigest(), size


def _key(path: str) -> str:
    return os.path.realpath(path)


def _remove(path: str) -> None:
    try:
        os.remove(path)
    except OSError:
        pass
