"""Ask the Chrome Web Store whether an extension has a newer version than a report.

Chrome's update service answers an update check with a short XML document that names the
newest version: https://developer.chrome.com/docs/extensions/how-to/distribute/host-on-linux
Nothing is downloaded. An answer is kept for a while, so that repeated requests do not ask
the store each time.
"""

import logging
import re
import threading
from datetime import datetime, timedelta, timezone
from typing import Any, Dict, NamedTuple, Optional, Tuple
from xml.etree import ElementTree

from extension_shield.core.store_download import request_headers, update_url
from extension_shield.utils.http_safety import safe_get
from extension_shield.utils.log_safety import describe

logger = logging.getLogger(__name__)

_HOSTS = {"clients2.google.com"}
_TIMEOUT = (3, 4)
_MAX_ANSWER_BYTES = 64 * 1024
_XML = "{http://www.google.com/update2/response}"
# Chrome's own format: one to four numbers.
_VERSION = re.compile(r"[0-9]{1,9}(\.[0-9]{1,9}){0,3}")

KEEP_ANSWER = timedelta(hours=1)
KEEP_NO_ANSWER = timedelta(minutes=10)
# The store can name a version before it gives out the package. The next scan then waits.
WAIT_FOR_PACKAGE = timedelta(days=1)
MAX_KEPT = 2000


class _Answer(NamedTuple):
    asked_at: datetime
    version: Optional[str]  # None when the store gave no answer
    newest: Tuple[int, ...]  # the newest version it has named so far, and when it did first
    since: datetime


_kept: Dict[str, _Answer] = {}
_lock = threading.Lock()


def has_newer_version(extension_id: str, version: Any, scanned_at: Optional[datetime]) -> bool:
    """Whether the store has a newer version than the one that was scanned.

    False when the store gives no answer. Also False for a day after a scan that got an older
    package although the store had already named the newer version.
    """
    scanned = _numbers(version)
    if scanned is None:
        return False
    answer = _ask_or_keep(extension_id)
    newest = _numbers(answer.version)
    if newest is None or newest <= scanned:
        return False
    if scanned_at is None or answer.since > scanned_at:
        return True
    return answer.asked_at - scanned_at >= WAIT_FOR_PACKAGE


def _ask_or_keep(extension_id: str) -> _Answer:
    now = datetime.now(timezone.utc)
    with _lock:
        kept = _kept.get(extension_id)
        if kept and now - kept.asked_at < (KEEP_ANSWER if kept.version else KEEP_NO_ANSWER):
            return kept
        newest, since = (kept.newest, kept.since) if kept else ((), now)
        # Kept before the store is asked: a second request meanwhile does not ask again.
        _kept.pop(extension_id, None)
        _kept[extension_id] = _Answer(now, None, newest, since)
        while len(_kept) > MAX_KEPT:
            del _kept[next(iter(_kept))]
    version = _ask_the_store(extension_id)
    if version and _numbers(version) > newest:
        newest, since = _numbers(version), now
    answer = _Answer(now, version, newest, since)
    with _lock:
        if extension_id in _kept:
            _kept[extension_id] = answer
    return answer


def _ask_the_store(extension_id: str) -> Optional[str]:
    try:
        response = safe_get(
            update_url(extension_id, response="updatecheck"),
            allowed_hosts=_HOSTS,
            timeout=_TIMEOUT,
            headers=request_headers(),
            allow_redirects=False,
            max_bytes=_MAX_ANSWER_BYTES,
        )
        # A real answer has no document type, which could define entities.
        if response.status_code != 200 or b"<!" in response.content:
            return None
        for app in ElementTree.fromstring(response.content).iter(f"{_XML}app"):
            update = app.find(f"{_XML}updatecheck")
            if app.get("appid") == extension_id and update is not None:
                version = update.get("version")
                return version if _numbers(version) else None
    except Exception as exc:
        logger.warning("The store did not name its version: %s", describe(exc))
    return None


def _numbers(version: Any) -> Optional[Tuple[int, ...]]:
    if not isinstance(version, str) or not _VERSION.fullmatch(version):
        return None
    numbers = [int(part) for part in version.split(".")]
    return tuple(numbers + [0] * (4 - len(numbers)))
