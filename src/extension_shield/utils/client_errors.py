"""Messages shown to clients when a scan fails.

A failed scan stores, and the API returns, one of a fixed set of messages. The
full exception is logged where it happens. Failures the website already treats
as an outage (credentials, connection, quota and rate limits, the external
download service) keep the outage message and error code 503.
"""

from typing import Any

from extension_shield.governance.retired_evidence import mentions_retired_provider

SERVICE_UNAVAILABLE_MESSAGE = (
    "ExtensionShield is temporarily unavailable. We're working to restore service "
    "and will be back shortly. Please try again in a few minutes."
)
SERVICE_UNAVAILABLE_CODE = 503

INVALID_INPUT_MESSAGE = (
    "Invalid input: not a Chrome Web Store URL, extension ID, or local CRX file."
)
DOWNLOAD_FAILED_MESSAGE = "The extension could not be downloaded. Please try again later."
ARCHIVE_UNREADABLE_MESSAGE = "The extension package could not be read."
PACKAGE_TOO_LARGE_MESSAGE = "The extension package is too large to scan."
ANALYSIS_FAILED_MESSAGE = "The analysis could not be completed. Please try again later."
SCAN_INTERRUPTED_MESSAGE = "The scan was interrupted. Please try again."
RATE_LIMITED_MESSAGE = "Rate limit reached. Some checks were skipped."
SCAN_FAILED_MESSAGE = "The scan failed. Please try again."

CLIENT_MESSAGES = frozenset(
    {
        SERVICE_UNAVAILABLE_MESSAGE,
        INVALID_INPUT_MESSAGE,
        DOWNLOAD_FAILED_MESSAGE,
        ARCHIVE_UNREADABLE_MESSAGE,
        PACKAGE_TOO_LARGE_MESSAGE,
        ANALYSIS_FAILED_MESSAGE,
        SCAN_INTERRUPTED_MESSAGE,
        RATE_LIMITED_MESSAGE,
        SCAN_FAILED_MESSAGE,
    }
)

# Matched case-insensitively. The first three groups are the classifier the
# workflow's exception handler has always used; the last group is wording the
# website already shows as an outage.
_SERVICE_KEYWORDS = (
    # credentials
    "sk-proj",
    "invalid_api_key",
    "incorrect api key",
    "authentication",
    "401",
    "api key",
    "apikey",
    # connection
    "connection refused",
    "errno 61",
    "errno 111",
    "timeout",
    "connection error",
    # quota and rate limits
    "token_quota_reached",
    "quota",
    "403",
    "rate limit",
    # external download service
    "chromestats",
    "chrome-stats",
    # already an outage on the website
    "llm service",
    "service_unavailable",
    "temporarily unavailable",
)


def is_service_failure(text: Any) -> bool:
    """True when a failure belongs to the outage class."""
    if not isinstance(text, str) or not text:
        return False
    if mentions_retired_provider(text):
        return True
    lowered = text.lower()
    return any(keyword in lowered for keyword in _SERVICE_KEYWORDS)


def failure_message(exc: BaseException, fallback: str) -> str:
    """The message to store for an exception: the outage message or ``fallback``."""
    return SERVICE_UNAVAILABLE_MESSAGE if is_service_failure(str(exc)) else fallback


def client_error(text: Any) -> str:
    """The message a client may see for a stored error.

    Known messages pass unchanged. Anything else, including errors saved before
    messages were fixed, becomes the outage message or a generic failure.
    """
    if text is None or text == "":
        return ""
    if not isinstance(text, str):
        text = str(text)
    if text in CLIENT_MESSAGES:
        return text
    if is_service_failure(text):
        return SERVICE_UNAVAILABLE_MESSAGE
    return SCAN_FAILED_MESSAGE
