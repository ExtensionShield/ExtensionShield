"""What the error reporter may send: types, frames, route templates and code places.

An event keeps each exception's type and stack frames, the route's template and
the request's method. A log record, whichever logger made it, is sent as one
fixed text that names its logger, its level and the module, function and line
that made it, and nothing else of the record: not its message, its arguments or
its extra fields. Exception messages, local variables, the request's URL, query
string, headers and body, and the text of any other message are not sent.
Breadcrumbs are this package's log records, each sent as the same fixed text.
The reporter adds no trace header to any outgoing request, and no setting turns
on its own debug output.
"""

from __future__ import annotations

import logging
import re
from datetime import datetime
from typing import Any, Dict, Optional

from extension_shield.api.access_log import METHODS

PACKAGE = "extension_shield"
UNMATCHED = "<unmatched>"
NOT_A_RECORD = "a message that is not a log record; its text is not sent"
TEMPLATE_SOURCES = {"route", "component"}

# The reporter's names for the logging levels, highest first.
LEVELS = (
    (logging.CRITICAL, "fatal"),
    (logging.ERROR, "error"),
    (logging.WARNING, "warning"),
    (logging.INFO, "info"),
)
NAME = r"[A-Za-z_][A-Za-z0-9_]{0,99}(?:\.[A-Za-z_][A-Za-z0-9_]{0,99}){0,9}"
CODE = r"<[A-Za-z_][A-Za-z0-9_]{0,99}>|[A-Za-z_][A-Za-z0-9_]{0,99}"
RECORD_TEXT = "{level} log record from {logger} at {module}.{function}, line {line}"
RECORD = re.compile(
    rf"(?P<level>fatal|error|warning|info|debug) log record from (?P<logger>{NAME}|<logger>)"
    rf" at (?P<module>{CODE})\.(?P<function>{CODE}), line (?P<line>0|[1-9][0-9]{{0,6}})"
)
TIMESTAMP = re.compile(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{1,6})?Z?")


def _ours(name: Any) -> bool:
    return isinstance(name, str) and (name == PACKAGE or name.startswith(PACKAGE + "."))


def _named(pattern: str, value: Any, fallback: str) -> str:
    return value if isinstance(value, str) and re.fullmatch(pattern, value) else fallback


def _level(levelno: Any) -> str:
    number = levelno if isinstance(levelno, int) else 0
    return next((name for floor, name in LEVELS if number >= floor), "debug")


def record_text(record: logging.LogRecord) -> str:
    """The one text sent for a log record: its logger, its level and its place in the code."""
    line = (
        record.lineno if isinstance(record.lineno, int) and 0 <= record.lineno < 10_000_000 else 0
    )
    return RECORD_TEXT.format(
        level=_level(record.levelno),
        logger=_named(NAME, record.name, "<logger>"),
        module=_named(CODE, record.module, "<module>"),
        function=_named(CODE, record.funcName, "<function>"),
        line=line,
    )


def _log_record(hint: Any) -> Optional[logging.LogRecord]:
    record = hint.get("log_record") if isinstance(hint, dict) else None
    return record if isinstance(record, logging.LogRecord) else None


def _without_locals(stacktrace: Any) -> None:
    if not isinstance(stacktrace, dict):
        return
    for frame in stacktrace.get("frames") or ():
        if isinstance(frame, dict):
            frame.pop("vars", None)


def _sent_breadcrumb(crumb: Any) -> Optional[Dict[str, Any]]:
    """A breadcrumb as it may be sent: one of this package's log records, as its fixed text."""
    if not isinstance(crumb, dict) or not isinstance(crumb.get("message"), str):
        return None
    match = RECORD.fullmatch(crumb["message"])
    if match is None or not _ours(match["logger"]) or crumb.get("category") != match["logger"]:
        return None
    sent = {
        "type": "log",
        "category": match["logger"],
        "level": match["level"],
        "message": match.group(0),
    }
    timestamp = crumb.get("timestamp")
    if isinstance(timestamp, datetime) or (
        isinstance(timestamp, str) and TIMESTAMP.fullmatch(timestamp)
    ):
        sent["timestamp"] = timestamp
    return sent


def _message_as_fixed_text(event: Dict[str, Any], record: Optional[logging.LogRecord]) -> None:
    """A log record's fixed text in place of its message; any other message's text dropped."""
    if record is not None:
        event["logentry"] = {"message": record_text(record)}
        event["logger"] = record.name
    elif "logentry" in event or "message" in event:
        event["logentry"] = {"message": NOT_A_RECORD}
    if "logger" in event:
        event["logger"] = _named(NAME, event["logger"], "<logger>")
    event.pop("message", None)


def before_send(event: Dict[str, Any], hint: Optional[Dict[str, Any]]) -> Dict[str, Any]:
    """Reduce an error event to what the module docstring lists."""
    request = event.get("request")
    if isinstance(request, dict):
        method = str(request.get("method") or "").upper()
        event["request"] = {"method": method if method in METHODS else "OTHER"}
    elif request is not None:
        event.pop("request", None)

    if "transaction" in event:
        source = (event.get("transaction_info") or {}).get("source")
        if source not in TEMPLATE_SOURCES:
            event["transaction"] = UNMATCHED
            event["transaction_info"] = {"source": "custom"}

    for value in (event.get("exception") or {}).get("values") or ():
        if isinstance(value, dict):
            value.pop("value", None)
            _without_locals(value.get("stacktrace"))
    for thread in (event.get("threads") or {}).get("values") or ():
        if isinstance(thread, dict):
            _without_locals(thread.get("stacktrace"))

    _message_as_fixed_text(event, _log_record(hint))
    event.pop("extra", None)

    breadcrumbs = event.get("breadcrumbs")
    if isinstance(breadcrumbs, dict):
        kept = (_sent_breadcrumb(crumb) for crumb in breadcrumbs.get("values") or ())
        breadcrumbs["values"] = [crumb for crumb in kept if crumb is not None]
    elif breadcrumbs is not None:
        event.pop("breadcrumbs", None)
    return event


def before_breadcrumb(
    crumb: Dict[str, Any], hint: Optional[Dict[str, Any]]
) -> Optional[Dict[str, Any]]:
    """Keep this package's log records only, each as its fixed text."""
    record = _log_record(hint)
    if not isinstance(crumb, dict) or record is None:
        return None
    return _sent_breadcrumb(
        {
            "category": record.name,
            "message": record_text(record),
            "timestamp": crumb.get("timestamp"),
        }
    )


def options() -> Dict[str, Any]:
    """The reporter's options: what an event holds, and what the reporter adds or writes."""
    return {
        "send_default_pii": False,
        "include_local_variables": False,
        "max_request_body_size": "never",
        "before_send": before_send,
        "before_breadcrumb": before_breadcrumb,
        # No outgoing request gets a sentry-trace or baggage header.
        "trace_propagation_targets": [],
        # Set here, so that SENTRY_DEBUG cannot turn on the reporter's own output.
        "debug": False,
    }
