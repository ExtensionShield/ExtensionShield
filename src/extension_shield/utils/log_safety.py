"""What a log line may say about an error: its type and where it was raised, never its text.

An exception's message can hold what the code was handling when it failed: an
id, a path, an address, a setting, or text from a package or from a reply. So a
log line names the exception's type and the code location that raised it, and a
traceback is written as its frames and its types only. The frames are code: the
file, the line, the function and that line's source.

``ExceptionText`` is a logging filter that does this for a record that carries
an exception. It keeps the record, its level and its exception, and sets the
text a formatter writes for that exception. ``configure()`` puts it on the web
server's error log and on the one handler that writes this package's warnings
and errors. That handler writes to standard error as it is when a line is
written, at warning and above, as the last-resort handler did before it, so
every line keeps its stream, its level and its text.

The rate limiter (slowapi) logs on its own logger. ``LimiterText`` writes each
of its records as a fixed message, chosen by which message it is, with none of
the record's arguments: never the address a request is counted under, the
request's path or an error's text. An exception is written as its frames and
types. The record keeps its logger and its level. ``configure()`` puts this
filter on the limiter's logger and adds no handler there, so the places a line
is written stay as they were.
"""

import logging
import sys
import traceback
from types import TracebackType
from typing import Dict, List, Optional, Set

PACKAGE = "extension_shield"
SERVER_ERROR_LOGGER = "uvicorn.error"
LIMITER_LOGGER = "slowapi"
# Exception groups are written to this depth, and this many members each.
MAX_DEPTH = 5
MAX_MEMBERS = 10

# The rate limiter's messages that hold no values, written as they are.
_LIMITER_FIXED = (
    "Rate limit storage unreachable - falling back to in-memory storage",
    "Rate limit storage recovered",
    "Failed to update rate limit headers. Swallowing error",
    "Failed to rate limit. Swallowing error",
    "Storage has been reset and all limits cleared",
    "This storage type does not support being reset",
)
# Each of the rate limiter's messages, and the fixed text written in its place.
LIMITER_MESSAGES: Dict[str, str] = {
    "ratelimit %s (%s) exceeded at endpoint: %s": "Rate limit exceeded",
    "Skipping limit: %s. Empty value found in parameters.": "Skipping a limit: a value it needs is empty",
    "failed to load ratelimit for view function %s (%s)": "Failed to load a route's rate limit",
    "Failed to configure throttling for %s (%s)": "Failed to configure a route's rate limit",
    **{message: message for message in _LIMITER_FIXED},
}
# Written for any other message on the rate limiter's logger.
LIMITER_OTHER = "Rate limiter message (its text is not written)"


def kind(error: BaseException) -> str:
    """The exception's type name: ``TimeoutError``, ``JSONDecodeError``."""
    return type(error).__name__


def _frames(tb: Optional[TracebackType]) -> traceback.StackSummary:
    return traceback.StackSummary.extract(traceback.walk_tb(tb), capture_locals=False)


def where(error: BaseException) -> str:
    """The module and line that raised it: the innermost frame in this package, else the innermost."""
    ours = innermost = ""
    for frame, line in traceback.walk_tb(error.__traceback__):
        module = str(frame.f_globals.get("__name__", "?"))
        innermost = f"{module}:{line}"
        if module == PACKAGE or module.startswith(PACKAGE + "."):
            ours = innermost
    return ours or innermost or "?"


def describe(error: BaseException) -> str:
    """``TimeoutError at extension_shield.core.analyzers.sast:604``."""
    return f"{kind(error)} at {where(error)}"


def _type_line(error: BaseException) -> str:
    cls = type(error)
    module = cls.__module__
    name = cls.__qualname__ if module in ("builtins", "__main__") else f"{module}.{cls.__qualname__}"
    return name + "\n"


def _render(
    error: BaseException,
    tb: Optional[TracebackType],
    lines: List[str],
    seen: Set[int],
    depth: int,
    prefix: str,
) -> None:
    seen.add(id(error))
    cause = error.__cause__
    context = None if error.__suppress_context__ else error.__context__
    if cause is not None and id(cause) not in seen:
        _render(cause, cause.__traceback__, lines, seen, depth, prefix)
        lines.append(f"{prefix}\n{prefix}The above exception was the direct cause of the following exception:\n{prefix}\n")
    elif context is not None and id(context) not in seen:
        _render(context, context.__traceback__, lines, seen, depth, prefix)
        lines.append(f"{prefix}\n{prefix}During handling of the above exception, another exception occurred:\n{prefix}\n")
    if tb is not None:
        lines.append(f"{prefix}Traceback (most recent call last):\n")
        for text in _frames(tb).format():
            lines.extend(f"{prefix}{part}\n" for part in text.rstrip("\n").split("\n"))
    lines.append(prefix + _type_line(error))
    members = getattr(error, "exceptions", None)
    if isinstance(error, BaseExceptionGroup) and members:
        if depth >= MAX_DEPTH:
            lines.append(f"{prefix}  ... {len(members)} grouped exceptions not written\n")
            return
        for number, member in enumerate(members[:MAX_MEMBERS], 1):
            lines.append(f"{prefix}  [{number}] grouped exception\n")
            if id(member) not in seen:
                _render(member, member.__traceback__, lines, seen, depth + 1, prefix + "  | ")
        if len(members) > MAX_MEMBERS:
            lines.append(f"{prefix}  ... {len(members) - MAX_MEMBERS} more grouped exceptions\n")


def traceback_text(error: BaseException, tb: Optional[TracebackType] = None) -> str:
    """The traceback as frames and type names, along the chain of causes: no message,
    note or local value of any exception in it."""
    lines: List[str] = []
    _render(error, tb if tb is not None else error.__traceback__, lines, set(), 0, "")
    return "".join(lines).rstrip("\n")


class ExceptionText(logging.Filter):
    """Keeps a record and its level, and writes its exception as frames and types only.

    A record whose message is itself an exception gets the exception's type as its
    message.
    """

    def filter(self, record: logging.LogRecord) -> bool:
        exc_info = record.exc_info
        if exc_info and isinstance(exc_info, tuple) and exc_info[1] is not None:
            record.exc_text = traceback_text(exc_info[1], exc_info[2])
        if isinstance(record.msg, BaseException):
            record.msg = f"{kind(record.msg)} (its message is not written)"
            record.args = None
        return True


EXCEPTION_TEXT = ExceptionText()


class LimiterText(logging.Filter):
    """Writes a rate limiter record as its fixed message, with no arguments, and its
    exception as frames and types only. The record keeps its logger and its level."""

    def filter(self, record: logging.LogRecord) -> bool:
        message = record.msg
        fixed = LIMITER_MESSAGES.get(message) if isinstance(message, str) else None
        record.msg = fixed or LIMITER_OTHER
        record.args = None
        exc_info = record.exc_info
        if exc_info and isinstance(exc_info, tuple) and exc_info[1] is not None:
            record.exc_text = traceback_text(exc_info[1], exc_info[2])
        return True


LIMITER_TEXT = LimiterText()


class _StandardError(logging.StreamHandler):
    """Writes to standard error as it is when a line is written, as the last-resort handler does."""

    def __init__(self) -> None:
        logging.Handler.__init__(self, logging.WARNING)

    @property
    def stream(self):  # type: ignore[override]
        return sys.stderr


def configure() -> None:
    """Put the filter on the web server's error log, and on the handler for this package's
    lines; and the rate limiter's filter on its logger."""
    errors = logging.getLogger(SERVER_ERROR_LOGGER)
    if EXCEPTION_TEXT not in errors.filters:
        errors.addFilter(EXCEPTION_TEXT)
    limiter = logging.getLogger(LIMITER_LOGGER)
    if LIMITER_TEXT not in limiter.filters:
        limiter.addFilter(LIMITER_TEXT)
    package = logging.getLogger(PACKAGE)
    if not any(isinstance(handler, _StandardError) for handler in package.handlers):
        handler = _StandardError()
        handler.addFilter(EXCEPTION_TEXT)
        package.addHandler(handler)
