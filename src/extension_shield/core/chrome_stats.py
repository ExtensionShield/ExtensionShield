"""chrome-stats.com client: an extension's detail record, and its package as a fallback download.

Off unless CHROMESTATS_API_KEY is set. Requests may only go to chrome-stats.com.
See https://chrome-stats.com/api/download for the API.
"""

import logging
import os
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlparse

from dotenv import load_dotenv

from extension_shield.core import intake
from extension_shield.core.config import get_settings
from extension_shield.core.store_download import max_package_bytes
from extension_shield.utils import http_safety

load_dotenv()
logger = logging.getLogger(__name__)

HOSTS = {"chrome-stats.com", ".chrome-stats.com"}
FORMATS = {"ZIP": ".zip", "CRX": ".crx"}

# Metadata kept from the detail record for a fallback download: (our key, API key).
# Only the first five reviews are kept; see _download_metadata.
_DETAIL_FIELDS = (
    ("name", "name"),
    ("version", None),
    ("description", "description"),
    ("full_summary", "fullSummary"),
    ("category", "category"),
    ("item_category", "itemCategory"),
    ("user_count", "userCount"),
    ("rating_value", "ratingValue"),
    ("rating_count", "ratingCount"),
    ("logo", "logo"),
    ("url", "url"),
    ("website", "website"),
    ("author", "author"),
    ("payment_type", "paymentType"),
    ("is_featured", "isFeatured"),
    ("is_trusted_publisher", "isTrustedPublisher"),
    ("privacy_policy_url", "privacyPolicyUrl"),
    ("platform", "platform"),
    ("last_update", "lastUpdate"),
    ("creation_date", "creationDate"),
    ("size", "size"),
    ("supported_languages", "supportedLanguages"),
    ("help_url", "helpUrl"),
    ("email", "email"),
    ("publisher_address", "publisherAddress"),
    ("publisher_country", "publisherCountry"),
    ("is_download_blocked", "isDownloadBlocked"),
    ("risk", "risk"),
    ("review_summary", "reviewSummary"),
    ("reviews", None),
    ("one_week_delta", "oneWeekDelta"),
    ("one_day_delta", "oneDayDelta"),
    ("manifest_json", "manifestJson"),
    ("manifest_summary", "manifestSummary"),
    ("media", "media"),
    ("small_banner", "smallBanner"),
    ("marquee_banner", "marqueeBanner"),
    ("num_screenshots", "numScreenshots"),
    ("num_videos", "numVideos"),
    ("related", "related"),
    ("alternatives", "alternatives"),
    ("cross_platform_data", "crossPlatformData"),
    ("all_ranks", "allRanks"),
    ("one_week_ago_ranks", "oneWeekAgoRanks"),
)


class ChromeStatsClient:
    """Reads chrome-stats.com with the configured API key."""

    def __init__(self):
        self.api_key = os.getenv("CHROMESTATS_API_KEY")
        self.base_url = os.getenv("CHROMESTATS_API_URL", "https://chrome-stats.com")
        self.enabled = bool(self.api_key)
        if not self.enabled:
            logger.warning("CHROMESTATS_API_KEY is not set; chrome-stats.com is not used")

    def details(self, extension_id: str) -> Optional[Dict[str, Any]]:
        """The detail record for an extension, or None when off or on any failure."""
        if not self.enabled:
            return None
        try:
            response = http_safety.safe_get(
                f"{self.base_url}/api/detail",
                allowed_hosts=HOSTS,
                headers={"Content-Type": "application/json", "X-API-Key": self.api_key},
                params={"id": extension_id},
                timeout=30,
            )
            response.raise_for_status()
            return response.json()
        except Exception as exc:
            logger.error("chrome-stats.com detail request failed for %s: %s", extension_id, exc)
            return None

    def download(
        self, extension_id: str, version: Optional[str] = None, file_format: str = "ZIP"
    ) -> Tuple[Optional[str], Optional[Dict[str, Any]]]:
        """Save the package into extension storage: (file path, metadata), or (None, None)."""
        if not self.enabled:
            logger.error("chrome-stats.com download is off (no API key)")
            return None, None
        if file_format not in FORMATS:
            logger.error("Unknown package format %s; use ZIP or CRX", file_format)
            return None, None
        details = self.details(extension_id)
        if not details:
            logger.error("No chrome-stats.com record for %s", extension_id)
            return None, None
        version = version or details.get("version")
        if not version:
            logger.error("chrome-stats.com record for %s has no version", extension_id)
            return None, None

        limit = max_package_bytes()
        path = None
        response = None
        try:
            response = http_safety.safe_get(
                f"{self.base_url}/api/download",
                allowed_hosts=HOSTS,
                headers={"X-API-Key": self.api_key},
                params={"id": extension_id, "type": file_format, "version": version},
                timeout=60,
                stream=True,
                max_bytes=limit,
            )
            response.raise_for_status()
            storage = get_settings().extension_storage_path
            os.makedirs(storage, exist_ok=True)
            label = details.get("name", "unknown").replace(" ", "_")[:50]
            path = os.path.join(storage, f"{label}_{extension_id}_{version}{FORMATS[file_format]}")
            # Hashed as it arrives; over the limit or cut off, nothing is kept.
            received = intake.receive(
                response, path, limit, source=intake.MIRROR, host=urlparse(self.base_url).hostname
            )
            size = received["size_bytes"]
            logger.info("Saved chrome-stats.com package %s (%.2f MB)", path, size / 1024 / 1024)
            return path, _download_metadata(extension_id, version, details, file_format, size)
        except Exception as exc:
            if path:
                _remove(path)
            logger.error("chrome-stats.com download failed for %s: %s", extension_id, exc)
            return None, None
        finally:
            if response is not None:
                try:
                    response.close()
                except Exception:
                    pass


def _download_metadata(
    extension_id: str, version: str, details: Dict[str, Any], file_format: str, size: int
) -> Dict[str, Any]:
    metadata: Dict[str, Any] = {"extension_id": extension_id}
    for key, api_key in _DETAIL_FIELDS:
        if key == "version":
            metadata[key] = version
        elif key == "reviews":
            metadata[key] = (details.get("reviews") or [])[:5]
        else:
            metadata[key] = details.get(api_key)
    metadata.update(
        download_source="chrome-stats.com",
        file_format=file_format,
        file_size=size,
        as_of_date=details.get("asOfDate"),
    )
    return metadata


def _remove(path: str) -> None:
    """Delete a partial download; a missing file is fine."""
    try:
        os.remove(path)
    except OSError:
        pass
