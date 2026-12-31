"""Download an extension package from the Chrome Web Store's update service.

Chrome asks https://clients2.google.com/service/update2/crx for a package and
follows a redirect to the file. We make the same request, pretending to be the
Chrome version in CHROME_VERSION, and save the package to extension storage.
The package is hashed as its bytes arrive (core/intake.py).
"""

import logging
import os
from datetime import datetime
from typing import Any, Dict, Optional
from urllib.parse import urlparse

from extension_shield.core import intake
from extension_shield.core.config import get_settings
from extension_shield.utils.extension import extract_extension_id_by_url
from extension_shield.utils.http_safety import safe_get
from extension_shield.utils.log_safety import describe

logger = logging.getLogger(__name__)

UPDATE_SERVICE = "https://clients2.google.com/service/update2/crx"
_UPDATE_HOSTS = {"clients2.google.com"}
_FILE_HOSTS = {"clients2.googleusercontent.com", "chrome.google.com"}
_PACKAGE_TYPES = (
    "application/x-chrome-extension",
    "application/octet-stream",
    "application/zip",
    "application/crx",
)
# Anything smaller is an error page or an empty answer, never a package.
_MIN_PACKAGE_BYTES = 1024
_CHUNK_BYTES = 8192


def chrome_version() -> str:
    return os.getenv("CHROME_VERSION", "131.0.0.0")


def max_package_bytes() -> int:
    """Large extensions exceed 75 MB, so the default limit is 200 MB (MAX_CRX_BYTES)."""
    return int(os.getenv("MAX_CRX_BYTES", str(200 * 1024 * 1024)))


def request_headers() -> Dict[str, str]:
    """Headers of a desktop Chrome. Without them server addresses often get an HTML page."""
    return {
        "User-Agent": (
            "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
            f"(KHTML, like Gecko) Chrome/{chrome_version()} Safari/537.36"
        ),
        "Accept": "application/x-chrome-extension,*/*",
    }


def update_url(extension_id: str, response: str = "redirect") -> str:
    """The update-service request for one extension, accepting CRX2 and CRX3.

    The service answers "redirect" with the package and "updatecheck" with its version.
    """
    return (
        f"{UPDATE_SERVICE}?response={response}&prodversion={chrome_version()}"
        f"&acceptformat=crx2%2Ccrx3&x=id%3D{extension_id}%26uc"
    )


def download_from_store(store_url: str) -> Optional[Dict[str, Any]]:
    """Download the package for a store URL (or bare id).

    Returns extension_id, file_path, file_size, download_url, file_hash and
    download_date, or None when the id is invalid or the download fails.
    """
    try:
        extension_id = extract_extension_id_by_url(store_url)
        if not extension_id:
            logger.warning("No extension id in the store address")
            return None
        storage = get_settings().extension_storage_path
        saved = save_package(extension_id, update_url(extension_id), storage)
        if not saved:
            logger.error("Store download failed")
            return None
        saved["download_date"] = datetime.now().strftime("%Y%m%d_%H%M%S")
        return saved
    except Exception as exc:
        logger.error("Store download failed: %s", describe(exc))
        return None


def save_package(extension_id: str, url: str, storage: str) -> Optional[Dict[str, Any]]:
    """Stream ``url`` to ``storage``/<id>.crx, hashing it as it arrives.

    None on any failure; no partial file is left.
    """
    path = os.path.join(storage, f"{extension_id}.crx")
    limit = max_package_bytes()
    try:
        logger.info("Downloading the package from the store")
        os.makedirs(storage, exist_ok=True)
        response = safe_get(
            url,
            allowed_hosts=_UPDATE_HOSTS,
            redirect_allowed_hosts=_FILE_HOSTS,
            stream=True,
            timeout=120,
            headers=request_headers(),
            max_bytes=limit,
        )
        response.raise_for_status()

        if not _acceptable_type(response.headers.get("content-type")):
            return None
        try:
            received = intake.receive(
                response,
                path,
                limit,
                source=intake.STORE,
                host=_host(response, url),
                chunk_size=_CHUNK_BYTES,
            )
        except intake.TooLarge:
            logger.error("The package is over the size limit; discarded")
            return None

        size = received["size_bytes"]
        if size < _MIN_PACKAGE_BYTES:
            logger.error(
                "The package is only %s bytes, an error page or empty answer; "
                "check CHROME_VERSION and the User-Agent",
                size,
            )
            _remove(path)
            intake.forget(path)
            return None

        logger.info("Saved the package (%s bytes)", size)
        return {
            "extension_id": extension_id,
            "file_path": path,
            "file_size": size,
            "download_url": url,
            "file_hash": received["sha256"],
        }
    except Exception as exc:
        logger.error("Download from the store failed: %s", describe(exc))
        return None


def _acceptable_type(header: Optional[str]) -> bool:
    """Refuse text answers (consent and error pages). An empty or unusual binary type passes."""
    media_type = (header or "").split(";")[0].strip().lower()
    if not media_type:
        return True
    if "text/html" in media_type or media_type.startswith("text/"):
        logger.warning("The store answered with something other than a package")
        return False
    if not any(known in media_type for known in _PACKAGE_TYPES):
        logger.warning("Unexpected package type")
    return True


def _host(response: Any, url: str) -> Optional[str]:
    """The host that served the file: the last one after the store's redirect."""
    served = getattr(response, "url", None)
    return urlparse(served if isinstance(served, str) else url).hostname


def _remove(path: str) -> None:
    if os.path.exists(path):
        os.remove(path)
