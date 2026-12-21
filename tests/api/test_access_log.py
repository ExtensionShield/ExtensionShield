"""The access line: one for each request, with the route's template and never its path.

The web server's own access line is off, however the service starts. Each case a
request can end in is written with a fixed word: a matched route as its
template, and a request that matched none as ``<unmatched>``, ``<redirect>`` or
``<preflight>``. Ids, query strings and visitor addresses never appear. The
middleware passes every message on as it came, so no response changes.

The last tests start the real web server the way the start script does, send it
each kind of request, a websocket handshake among them, and read everything it
printed.
"""

import asyncio
import http.client
import importlib
import json
import logging
import os
import re
import socket
import subprocess
import sys
import time

import pytest
from fastapi.testclient import TestClient

from extension_shield.api import access_log
from extension_shield.api.database import Database
from extension_shield.core.config import get_settings

main = importlib.import_module("extension_shield.api.main")

PATH_CANARY = "cnrypathx4q8"
QUERY_CANARY = "cnryqueryr2v6"
ADDRESS_CANARY = "203.0.113.77"
MESSAGE_CANARY = "cnrymessagek7d3"
CANARIES = (PATH_CANARY, QUERY_CANARY, ADDRESS_CANARY)
STATUS_ROUTE = "/api/scan/status/{extension_id}"
RAISE_ROUTE = "/__access-log-test/raise/{value}"
DEV_ORIGIN = "http://localhost:5173"
LINE = re.compile(
    r"access method=(?P<method>\S+) route=(?P<route>\S+) status=(?P<status>\S+) "
    r"outcome=(?P<outcome>\S+) ms=(?P<ms>\d+)$"
)


class _Lines(logging.Handler):
    def __init__(self) -> None:
        super().__init__(logging.DEBUG)
        self.records = []

    def emit(self, record: logging.LogRecord) -> None:
        self.records.append(record)


def _fields(message: str) -> dict:
    found = LINE.search(message)
    assert found, message
    return found.groupdict()


async def _raise(value: str):
    raise RuntimeError(MESSAGE_CANARY)


@pytest.fixture
def lines():
    handler = _Lines()
    access_log.logger.addHandler(handler)
    try:
        yield handler.records
    finally:
        access_log.logger.removeHandler(handler)


@pytest.fixture
def api(monkeypatch, tmp_path):
    monkeypatch.setenv("EXTENSION_STORAGE_PATH", str(tmp_path / "storage"))
    get_settings.cache_clear()
    monkeypatch.setattr(main, "db", Database(str(tmp_path / "scan.db")))
    monkeypatch.setattr(main, "RESULTS_DIR", tmp_path)
    main.app.add_api_route(RAISE_ROUTE, _raise, methods=["GET"])
    try:
        yield TestClient(main.app, raise_server_exceptions=False)
    finally:
        main.app.router.routes[:] = [
            route for route in main.app.router.routes if getattr(route, "path", None) != RAISE_ROUTE
        ]
        monkeypatch.undo()
        get_settings.cache_clear()


def _one(lines, response, method, route, outcome):
    assert len(lines) == 1, [record.getMessage() for record in lines]
    record = lines[0]
    message = record.getMessage()
    for canary in CANARIES + (MESSAGE_CANARY,):
        assert canary not in message
        assert canary not in repr(record.args)
    fields = _fields(message)
    status = "-" if outcome == "exception" else str(response.status_code)
    assert (fields["method"], fields["route"], fields["status"], fields["outcome"]) == (
        method,
        route,
        status,
        outcome,
    )
    assert record.levelno == logging.INFO
    lines.clear()


def test_a_matched_route_is_written_as_its_template(api, lines):
    response = api.get(
        f"/api/scan/status/{PATH_CANARY}?token={QUERY_CANARY}",
        headers={"X-Forwarded-For": ADDRESS_CANARY},
    )
    assert response.status_code == 200
    _one(lines, response, "GET", STATUS_ROUTE, "ok")

    response = api.head(f"/api/scan/status/{PATH_CANARY}")
    _one(lines, response, "HEAD", STATUS_ROUTE, "ok" if response.status_code == 200 else "method_not_allowed")


def test_an_unmatched_path_is_written_as_unmatched(api, lines):
    response = api.get(f"/{PATH_CANARY}/nothing?token={QUERY_CANARY}")
    assert response.status_code == 404
    _one(lines, response, "GET", "<unmatched>", "not_found")


def test_a_wrong_method_and_an_unknown_one(api, lines):
    response = api.delete(f"/api/scan/status/{PATH_CANARY}")
    assert response.status_code == 405
    _one(lines, response, "DELETE", STATUS_ROUTE, "method_not_allowed")

    response = api.request("PROPFIND", f"/api/scan/status/{PATH_CANARY}?token={QUERY_CANARY}")
    assert response.status_code == 405
    _one(lines, response, "OTHER", STATUS_ROUTE, "method_not_allowed")


def test_a_validation_failure(api, lines):
    response = api.post("/api/scan/trigger", json={"nothing": QUERY_CANARY})
    assert response.status_code == 422
    _one(lines, response, "POST", "/api/scan/trigger", "validation_failed")


def test_redirects_made_by_the_router_and_by_the_domain_check(api, lines):
    response = api.get(f"/api/scan/status/{PATH_CANARY}/", follow_redirects=False)
    assert response.status_code == 307
    _one(lines, response, "GET", "<redirect>", "redirect")

    other_domain = TestClient(main.app, base_url="http://extensionscanner.com")
    response = other_domain.get(
        f"/api/scan/status/{PATH_CANARY}?token={QUERY_CANARY}", follow_redirects=False
    )
    assert response.status_code == 301
    _one(lines, response, "GET", "<redirect>", "redirect")


def test_a_preflight_answered_before_routing(api, lines):
    preflight = {"Access-Control-Request-Method": "GET"}
    response = api.options(
        f"/api/scan/status/{PATH_CANARY}?token={QUERY_CANARY}",
        headers={"Origin": DEV_ORIGIN, **preflight},
    )
    assert response.status_code == 200
    _one(lines, response, "OPTIONS", "<preflight>", "preflight")

    response = api.options(
        f"/api/scan/status/{PATH_CANARY}",
        headers={"Origin": f"https://{PATH_CANARY}.example", **preflight},
    )
    assert response.status_code == 400
    _one(lines, response, "OPTIONS", "<preflight>", "preflight")


def test_an_exception_is_written_as_exception(api, lines):
    response = api.get(f"/__access-log-test/raise/{PATH_CANARY}?token={QUERY_CANARY}")
    assert response.status_code >= 500
    _one(lines, response, "GET", RAISE_ROUTE, "exception")


def test_the_line_goes_to_standard_output(api, capsys):
    api.get(f"/{PATH_CANARY}?token={QUERY_CANARY}")
    out, err = capsys.readouterr()
    assert out.strip().splitlines()[-1].startswith("INFO:     access method=GET route=<unmatched>")
    for canary in CANARIES:
        assert canary not in out
        assert canary not in err


@pytest.mark.parametrize(
    "status, raised, route, outcome",
    [
        (200, False, "/r", "ok"),
        (204, False, "/r", "ok"),
        (301, False, "<redirect>", "redirect"),
        (400, False, "<preflight>", "preflight"),
        (401, False, "/r", "client_error"),
        (404, False, "<unmatched>", "not_found"),
        (429, False, "/r", "rate_limited"),
        (503, False, "/r", "server_error"),
        (None, False, "/r", "no_response"),
        (None, True, "/r", "exception"),
        (500, True, "/r", "exception"),
    ],
)
def test_each_outcome_word(status, raised, route, outcome):
    assert access_log.outcome_of(status, raised, route) == outcome


def test_a_route_is_never_read_from_the_path():
    scope = {"type": "http", "method": "GET", "path": f"/{PATH_CANARY}", "headers": []}
    for status in (None, 200, 404, 500):
        assert PATH_CANARY not in access_log.route_of(scope, status)
    scope["route"] = type("Route", (), {"path": f"{PATH_CANARY}"})()
    assert access_log.route_of(scope, 404) == "<unmatched>"


def test_the_middleware_passes_every_message_on_as_it_came(lines):
    start = {"type": "http.response.start", "status": 201, "headers": [(b"x-a", b"1")]}
    bodies = [
        {"type": "http.response.body", "body": b"one", "more_body": True},
        {"type": "http.response.body", "body": b"two"},
    ]
    received = []

    async def app(scope, receive, send):
        assert await receive() is incoming
        await send(start)
        for body in bodies:
            await send(body)

    incoming = {"type": "http.request", "body": b"", "more_body": False}

    async def receive():
        return incoming

    async def send(message):
        received.append(message)

    scope = {"type": "http", "method": "POST", "path": "/x", "headers": []}
    asyncio.run(access_log.AccessLog(app)(scope, receive, send))
    assert received == [start] + bodies
    assert all(a is b for a, b in zip(received, [start] + bodies))
    assert _fields(lines[0].getMessage())["status"] == "201"


def test_an_error_is_raised_again_as_it_came(lines):
    error = RuntimeError(MESSAGE_CANARY)

    async def app(scope, receive, send):
        raise error

    scope = {"type": "http", "method": "GET", "path": "/x", "headers": []}
    with pytest.raises(RuntimeError) as raised:
        asyncio.run(access_log.AccessLog(app)(scope, None, None))
    assert raised.value is error
    assert _fields(lines[0].getMessage())["outcome"] == "exception"


def test_other_scopes_pass_through_without_a_line(lines):
    seen = []

    async def app(scope, receive, send):
        seen.append(scope["type"])

    for kind in ("lifespan", "websocket"):
        asyncio.run(access_log.AccessLog(app)({"type": kind}, None, None))
    assert seen == ["lifespan", "websocket"]
    assert lines == []


def test_the_websocket_line_keeps_its_level_without_the_address_or_path():
    for template, args in (
        ('%s - "WebSocket %s" [accepted]', (ADDRESS_CANARY, f"/{PATH_CANARY}?q={QUERY_CANARY}")),
        ('%s - "WebSocket %s" 403', (ADDRESS_CANARY, f"/{PATH_CANARY}?q={QUERY_CANARY}")),
        ('%s - "WebSocket %s" %d', (ADDRESS_CANARY, f"/{PATH_CANARY}?q={QUERY_CANARY}", 404)),
    ):
        record = logging.LogRecord("uvicorn.error", logging.INFO, __file__, 1, template, args, None)
        assert access_log._WEBSOCKET_LINES.filter(record) is True
        message = record.getMessage()
        assert record.levelno == logging.INFO
        assert message.startswith('- - "WebSocket <websocket>"')
        for canary in CANARIES:
            assert canary not in message


def test_configure_is_idempotent():
    access_log.configure()
    access_log.configure()
    own = [h for h in access_log.logger.handlers if isinstance(h, access_log._StandardOutput)]
    assert len(own) == 1
    errors = logging.getLogger(access_log.SERVER_ERROR_LOGGER)
    assert errors.filters.count(access_log._WEBSOCKET_LINES) == 1


# --- the service as the start script starts it --------------------------------------

# Every connection that would leave this machine, and every program, is refused.
_GUARD = r"""
import sys

def _refuse(event, args):
    if event == "socket.connect":
        address = args[1]
        host = str(address[0] if isinstance(address, tuple) else address)
        if not (host.startswith(("127.", "/")) or host in ("::1", "localhost")):
            raise PermissionError("outside connection refused")
    elif event in ("subprocess.Popen", "os.system", "os.posix_spawn", "os.exec"):
        raise PermissionError("program refused")

sys.addaudithook(_refuse)
"""

# The loggers as they stand once the service has started.
_STATE = (
    _GUARD
    + r"""
import importlib, json, logging
import uvicorn

if sys.argv[1] == "start-script":
    # As `uvicorn extension_shield.api.main:app ...`: logging first, then the app.
    config = uvicorn.Config(
        "extension_shield.api.main:app", host="127.0.0.1", port=8007, forwarded_allow_ips="*"
    )
    config.load()
else:
    # As the module's own run block: the app first, then the web server.
    from extension_shield.api.main import app
    config = uvicorn.Config(app, host="127.0.0.1", port=8007, access_log=False)
for name in ("extension_shield.workflow.graph", "extension_shield.pipeline.compare",
             "extension_shield.core.analyzers.sast", "extension_shield.llm.clients.fallback"):
    importlib.import_module(name)

def handlers(logger):
    return [
        [type(h).__name__, getattr(getattr(h, "stream", None), "name", None), logging.getLevelName(h.level)]
        for h in logger.handlers
    ]

loggers = {"root": logging.getLogger()}
loggers.update(
    (name, each) for name, each in logging.root.manager.loggerDict.items() if isinstance(each, logging.Logger)
)
print(json.dumps({
    name: {
        "level": logging.getLevelName(each.level),
        "effective": logging.getLevelName(each.getEffectiveLevel()),
        "propagate": each.propagate,
        "handlers": handlers(each),
        "filters": [type(f).__name__ for f in each.filters],
        "handler_filters": [[type(f).__name__ for f in h.filters] for h in each.handlers],
    }
    for name, each in loggers.items()
}))
"""
)

_SERVER = (
    _GUARD
    + r"""
import uvicorn

# As the start script starts the service: the web server sets up its logging, then
# loads the app. A route that raises is added to the app before it serves.
config = uvicorn.Config(
    "extension_shield.api.main:app", host="127.0.0.1", port=int(sys.argv[1]), forwarded_allow_ips="*"
)
from extension_shield.api import main

async def _raise(value: str):
    raise RuntimeError(sys.argv[2])

main.app.add_api_route("/__access-log-test/raise/{value}", _raise, methods=["GET"])
uvicorn.Server(config).run()
"""
)


def _service_env(work):
    env = {
        key: value
        for key, value in os.environ.items()
        if not key.startswith(("SENTRY_", "SUPABASE_", "CORS_")) and key not in ("ENV", "DATABASE_URL")
    }
    env.update(
        PYTHON_DOTENV_DISABLED="1",
        DATABASE_PATH=str(work / "scan.db"),
        EXTENSION_STORAGE_PATH=str(work / "storage"),
    )
    return env


@pytest.mark.parametrize("start", ["start-script", "run-block"])
def test_only_the_safe_line_is_set_up_once_the_service_starts(start, tmp_path):
    result = subprocess.run(
        [sys.executable, "-c", _STATE, start],
        capture_output=True,
        text=True,
        env=_service_env(tmp_path),
        timeout=120,
    )
    assert result.returncode == 0, result.stderr[-2000:]
    state = json.loads(result.stdout.strip().splitlines()[-1])

    # The web server's raw access line has nowhere to go.
    assert state["uvicorn.access"]["handlers"] == []
    assert state["uvicorn.access"]["propagate"] is False
    assert state["extension_shield.access"] == {
        "level": "INFO",
        "effective": "INFO",
        "propagate": False,
        "handlers": [["_StandardOutput", "<stdout>", "INFO"]],
        "filters": [],
        "handler_filters": [[]],
    }
    # This package's warnings and errors go to standard error, as before, with
    # an exception written as its frames and types.
    assert state["extension_shield"] == {
        "level": "NOTSET",
        "effective": "WARNING",
        "propagate": True,
        "handlers": [["_StandardError", "<stderr>", "WARNING"]],
        "filters": [],
        "handler_filters": [["ExceptionText"]],
    }
    # The web server's error log keeps its level and drops exception text.
    assert state["uvicorn.error"]["level"] == "INFO"
    assert state["uvicorn.error"]["filters"] == ["_WebSocketLines", "ExceptionText"]
    # Only these write anywhere: the web server's own lines, this package's
    # warnings and errors, and the access line.
    writing = {
        name: entry["handlers"]
        for name, entry in state.items()
        if any(kind not in ("NullHandler", "BlackHoleHandler") for kind, _, _ in entry["handlers"])
    }
    assert writing == {
        "uvicorn": [["StreamHandler", "<stderr>", "NOTSET"]],
        "extension_shield": [["_StandardError", "<stderr>", "WARNING"]],
        "extension_shield.access": [["_StandardOutput", "<stdout>", "INFO"]],
    }
    # Nothing writes below warning, apart from the web server's own lines and the access line.
    assert state["root"]["level"] == "WARNING"
    below = sorted(
        name
        for name, entry in state.items()
        if entry["effective"] in ("DEBUG", "INFO")
        and not (name == "uvicorn" or name.startswith("uvicorn.") or name == "extension_shield.access")
    )
    assert below == []


def _free_port() -> int:
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def _request(port, method, path, headers=None, body=None):
    connection = http.client.HTTPConnection("127.0.0.1", port, timeout=30)
    try:
        connection.request(method, path, body=body, headers={"X-Forwarded-For": ADDRESS_CANARY, **(headers or {})})
        response = connection.getresponse()
        response.read()
        return response.status
    finally:
        connection.close()


def _websocket(port, path):
    with socket.create_connection(("127.0.0.1", port), timeout=30) as raw:
        raw.sendall(
            (
                f"GET {path} HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nUpgrade: websocket\r\n"
                "Connection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n"
                f"Sec-WebSocket-Version: 13\r\nX-Forwarded-For: {ADDRESS_CANARY}\r\n\r\n"
            ).encode()
        )
        return raw.recv(64).split(b" ")[1].decode()


@pytest.fixture(scope="module")
def served(tmp_path_factory):
    """The real web server, started as the start script starts it, and what it printed."""
    work = tmp_path_factory.mktemp("served")
    port = _free_port()
    out, err = (open(work / name, "w+", encoding="utf-8") for name in ("stdout", "stderr"))
    server = subprocess.Popen(
        [sys.executable, "-c", _SERVER, str(port), MESSAGE_CANARY],
        stdout=out,
        stderr=err,
        env=_service_env(work),
    )
    statuses = {}
    try:
        deadline = time.monotonic() + 120
        while True:
            assert server.poll() is None, "the service stopped while starting"
            try:
                socket.create_connection(("127.0.0.1", port), timeout=1).close()
                break
            except OSError:
                assert time.monotonic() < deadline, "the service did not start"
                time.sleep(0.2)
        status_path = f"/api/scan/status/{PATH_CANARY}"
        statuses["matched"] = _request(port, "GET", f"{status_path}?token={QUERY_CANARY}")
        statuses["unmatched"] = _request(port, "GET", f"/{PATH_CANARY}/nothing?token={QUERY_CANARY}")
        statuses["wrong method"] = _request(port, "DELETE", status_path)
        statuses["unknown method"] = _request(port, "PROPFIND", f"{status_path}?token={QUERY_CANARY}")
        statuses["validation"] = _request(
            port,
            "POST",
            "/api/scan/trigger",
            {"Content-Type": "application/json"},
            json.dumps({"nothing": QUERY_CANARY}),
        )
        statuses["slash redirect"] = _request(port, "GET", f"{status_path}/?token={QUERY_CANARY}")
        statuses["domain redirect"] = _request(
            port, "GET", f"{status_path}?token={QUERY_CANARY}", {"Host": "extensionscanner.com"}
        )
        statuses["preflight"] = _request(
            port,
            "OPTIONS",
            f"{status_path}?token={QUERY_CANARY}",
            {"Origin": DEV_ORIGIN, "Access-Control-Request-Method": "GET"},
        )
        statuses["exception"] = _request(port, "GET", f"/__access-log-test/raise/{PATH_CANARY}")
        statuses["websocket"] = _websocket(port, f"/{PATH_CANARY}/socket?token={QUERY_CANARY}")
        time.sleep(0.5)
    finally:
        server.terminate()
        try:
            server.wait(timeout=30)
        except subprocess.TimeoutExpired:
            server.kill()
            server.wait()
    out.seek(0)
    err.seek(0)
    printed = out.read(), err.read()
    out.close()
    err.close()
    return statuses, printed


def test_the_service_answers_each_request_as_before(served):
    statuses, _ = served
    assert statuses == {
        "matched": 200,
        "unmatched": 404,
        "wrong method": 405,
        "unknown method": 405,
        "validation": 422,
        "slash redirect": 307,
        "domain redirect": 301,
        "preflight": 200,
        "exception": 500,
        "websocket": "403",
    }


def test_the_service_prints_no_path_query_address_or_error_message(served):
    _, (stdout, stderr) = served
    assert "Uvicorn running on" in stderr
    for canary in CANARIES + (MESSAGE_CANARY,):
        assert canary not in stdout
        assert canary not in stderr
    # The web server's own access line is never written.
    assert "HTTP/1.1" not in stdout + stderr


def test_the_service_still_writes_where_and_what_failed(served):
    _, (_, stderr) = served
    # The global handler's line and the web server's error log, each with the
    # exception's frames and type.
    assert "Unhandled exception: RuntimeError" in stderr
    assert "Exception in ASGI application" in stderr
    assert stderr.count("Traceback (most recent call last):") >= 2
    assert "RuntimeError (its message is not written)" not in stderr
    assert "\nRuntimeError\n" in stderr


def test_the_service_writes_one_safe_line_for_each_request(served):
    _, (stdout, _) = served
    written = [
        tuple(_fields(line)[k] for k in ("method", "route", "status", "outcome"))
        for line in stdout.splitlines()
        if " access method=" in line
    ]
    assert written == [
        ("GET", STATUS_ROUTE, "200", "ok"),
        ("GET", "<unmatched>", "404", "not_found"),
        ("DELETE", STATUS_ROUTE, "405", "method_not_allowed"),
        ("OTHER", STATUS_ROUTE, "405", "method_not_allowed"),
        ("POST", "/api/scan/trigger", "422", "validation_failed"),
        ("GET", "<redirect>", "307", "redirect"),
        ("GET", "<redirect>", "301", "redirect"),
        ("OPTIONS", "<preflight>", "200", "preflight"),
        ("GET", RAISE_ROUTE, "-", "exception"),
    ]


def test_the_websocket_line_is_kept_without_its_address_or_path(served):
    _, (_, stderr) = served
    assert '- - "WebSocket <websocket>" 403' in stderr
