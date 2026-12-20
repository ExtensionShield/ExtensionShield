"""One access line per request: the method, the route it matched, the status and the time.

The web server's own access line is turned off here, and this one is written
instead, to standard output, where the web server writes its own. It never holds
the request's path, its query string or the visitor's address: a route is
written as its template, such as ``/api/scan/status/{extension_id}``, and a
request that matched no route is written as what happened to it:
``<preflight>``, ``<redirect>``, ``<unmatched>`` or ``<none>``. A method outside
a fixed list is written as ``OTHER``.

The service has no websocket route, so every websocket handshake is refused.
The web server's line for it is kept, at its level, with ``-`` for the address
and ``<websocket>`` for the path.

``configure()`` runs when the API module is imported. Every way the service
starts (the start script, the Makefile targets, a start command given to the
host) loads the app after the web server has set up its logging, so the web
server's access line stays off. The module's own run block starts the server
with its access line off as well.
"""

import logging
import sys
import time
from typing import Any, Awaitable, Callable, Dict, MutableMapping, Optional

logger = logging.getLogger("extension_shield.access")

SERVER_ACCESS_LOGGER = "uvicorn.access"
SERVER_ERROR_LOGGER = "uvicorn.error"
# The start of the web server's websocket handshake lines: an address, a path, then a status.
WEBSOCKET_LINE = '%s - "WebSocket %s"'
METHODS = frozenset({"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"})
FORMAT = "%(levelname)s:     %(message)s"

Scope = MutableMapping[str, Any]
Message = MutableMapping[str, Any]
Receive = Callable[[], Awaitable[Message]]
Send = Callable[[Message], Awaitable[None]]


class _StandardOutput(logging.StreamHandler):
    """Writes to standard output as it is when a line is written, as the last-resort
    handler does for standard error."""

    def __init__(self) -> None:
        logging.Handler.__init__(self, logging.INFO)

    @property
    def stream(self):  # type: ignore[override]
        return sys.stdout


class _WebSocketLines(logging.Filter):
    """Keeps the web server's websocket handshake line, without the address or the path."""

    def filter(self, record: logging.LogRecord) -> bool:
        if isinstance(record.msg, str) and record.msg.startswith(WEBSOCKET_LINE):
            args = record.args if isinstance(record.args, tuple) else ()
            record.args = ("-", "<websocket>") + tuple(args[2:])
        return True


_WEBSOCKET_LINES = _WebSocketLines()


def configure() -> None:
    """Write access lines to standard output, and turn off the web server's own."""
    if not any(isinstance(handler, _StandardOutput) for handler in logger.handlers):
        handler = _StandardOutput()
        handler.setFormatter(logging.Formatter(FORMAT))
        logger.addHandler(handler)
    logger.setLevel(logging.INFO)
    logger.propagate = False
    # As the web server's own --no-access-log does: with no handler, it writes no line.
    server = logging.getLogger(SERVER_ACCESS_LOGGER)
    server.handlers = []
    server.propagate = False
    errors = logging.getLogger(SERVER_ERROR_LOGGER)
    if _WEBSOCKET_LINES not in errors.filters:
        errors.addFilter(_WEBSOCKET_LINES)


def _header(scope: Scope, name: bytes) -> bool:
    return any(key.lower() == name for key, _ in scope.get("headers") or [])


def route_of(scope: Scope, status: Optional[int]) -> str:
    """The route's template, or what happened to a request that matched none."""
    template = getattr(scope.get("route"), "path", None)
    if isinstance(template, str) and template.startswith("/"):
        return template
    if scope.get("method") == "OPTIONS" and _header(scope, b"access-control-request-method"):
        return "<preflight>"
    if status is not None and 300 <= status < 400:
        return "<redirect>"
    if status == 404:
        return "<unmatched>"
    return "<none>"


OUTCOMES: Dict[int, str] = {
    404: "not_found",
    405: "method_not_allowed",
    422: "validation_failed",
    429: "rate_limited",
}


def outcome_of(status: Optional[int], raised: bool, route: str) -> str:
    """A fixed word for how the request ended."""
    if raised:
        return "exception"
    if status is None:
        return "no_response"
    if route == "<preflight>":
        return "preflight"
    if status in OUTCOMES:
        return OUTCOMES[status]
    if status < 300:
        return "ok"
    if status < 400:
        return "redirect"
    if status < 500:
        return "client_error"
    return "server_error"


def write(scope: Scope, status: Optional[int], started: float, raised: bool) -> None:
    """Write the request's access line."""
    method = scope.get("method")
    method = method if method in METHODS else "OTHER"
    route = route_of(scope, status)
    logger.info(
        "access method=%s route=%s status=%s outcome=%s ms=%d",
        method,
        route,
        "-" if status is None else int(status),
        outcome_of(status, raised, route),
        round((time.perf_counter() - started) * 1000),
    )


class AccessLog:
    """ASGI middleware: one access line for each HTTP request, after its response.

    It reads the status as the response starts and passes every message on
    unchanged. An error raised through it is written as ``exception`` and raised
    again as it came. It is the outermost middleware the app adds; the
    framework's own error middleware sits outside it, so a request that raises
    has no status here yet, and its line says ``status=-``.
    """

    def __init__(self, app: Callable[[Scope, Receive, Send], Awaitable[None]]) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        started = time.perf_counter()
        status: Optional[int] = None

        async def sending(message: Message) -> None:
            nonlocal status
            if message.get("type") == "http.response.start":
                status = message.get("status")
            await send(message)

        try:
            await self.app(scope, receive, sending)
        except BaseException:
            write(scope, status, started, raised=True)
            raise
        write(scope, status, started, raised=False)
