"""A rate-limit refusal is logged as fixed text, without the address or the path (utils/log_safety.py).

The rate limiter (slowapi) logs on its own logger. Each of its records keeps its
logger and its level and is written as a fixed message with no arguments; an
exception is written as its frames and types. Requests come from documentation
addresses, directly and through the edge, on a route the default limit covers
and on one with its own limit. The responses are as they were, and the API's own
refusals (the anonymous cooldown and the daily scan limit) write no address
either.
"""

import ast
import importlib
import io
import ipaddress
import logging
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Dict, List, Optional, Tuple

import pytest
import slowapi
from fastapi.testclient import TestClient

from extension_shield.api import visitor_address as va
from extension_shield.api.database import Database
from extension_shield.utils import log_safety
from tests.privacy.markers import leaks, watching

main = importlib.import_module("extension_shield.api.main")

LIMITER = "slowapi"
REFUSAL = "Rate limit exceeded"
EXTENSION_ID = "abcdefghijklmnopabcdefghijklmnop"
STATUS_PATH = f"/api/scan/status/{EXTENSION_ID}"
BATCH_PATH = "/api/scan/batch-status"
STORE_URL = f"https://chromewebstore.google.com/detail/notes/{EXTENSION_ID}"
SECRET = "e" * va.MIN_EDGE_SECRET_LENGTH
# The test puts this network in the edge's ranges, so its addresses stand in for the edge.
EDGE_NETWORK = ipaddress.ip_network("198.51.100.0/24")
ERROR_TEXT = "cnryerrortextq7w2"
LEVELS = {
    "debug": logging.DEBUG,
    "info": logging.INFO,
    "warning": logging.WARNING,
    "warn": logging.WARNING,
    "error": logging.ERROR,
    "exception": logging.ERROR,
    "critical": logging.CRITICAL,
}


@dataclass(frozen=True)
class Caller:
    peer: str
    headers: Dict[str, str]
    counted: str
    forbidden: Tuple[str, ...]


CALLERS = {
    "ipv4": Caller("192.0.2.44", {}, "192.0.2.44", ("192.0.2.44",)),
    "ipv6": Caller(
        "2001:db8:aa:bb:cc:dd:ee:ff",
        {},
        "2001:db8:aa:bb::/64",
        ("2001:db8:aa:bb:cc:dd:ee:ff", "2001:db8:aa:bb::/64", "2001:db8:aa:bb"),
    ),
    "edge": Caller(
        "198.51.100.10",
        {"X-ES-Edge-Auth": SECRET, "X-ES-Visitor-IP": "192.0.2.77"},
        "192.0.2.77",
        ("192.0.2.77", "198.51.100.10", SECRET),
    ),
}


@dataclass(frozen=True)
class Route:
    method: str
    path: str
    body: Optional[dict]
    allowed: int
    forbidden: Tuple[str, ...]


ROUTES = {
    # The default limit, applied by the limiter's middleware.
    "default limit": Route("GET", STATUS_PATH, None, 100, (EXTENSION_ID, STATUS_PATH)),
    # A route's own limit, applied by its decorator.
    "route limit": Route("POST", BATCH_PATH, {"extension_ids": [EXTENSION_ID]}, 60, (EXTENSION_ID,)),
}


def written(record: logging.LogRecord) -> str:
    """The line logging.basicConfig()'s handler writes for the record, its exception included."""
    return logging.Formatter(logging.BASIC_FORMAT).format(logging.makeLogRecord(vars(record)))


def limiter_records(records: List[logging.LogRecord]) -> List[logging.LogRecord]:
    return [record for record in records if record.name == LIMITER]


@pytest.fixture
def api(monkeypatch):
    """The API with its own limits, fresh counts, and the test's network standing in for the edge."""
    assert main.limiter is not None
    monkeypatch.setattr(main, "EDGE_SECRET", SECRET)
    monkeypatch.setattr(va, "CLOUDFLARE_NETWORKS", (EDGE_NETWORK,))
    va._noted.clear()
    main.limiter.reset()
    yield
    main.limiter.reset()
    va._noted.clear()


def refuse(client: TestClient, route: Route, headers: Dict[str, str]):
    """Requests until one is refused: the refusal and how many were answered before it."""
    for answered in range(route.allowed + 1):
        response = client.request(route.method, route.path, json=route.body, headers=headers)
        if response.status_code == 429:
            return response, answered
        assert response.status_code == 200
    pytest.fail(f"no refusal after {route.allowed + 1} requests")


@pytest.mark.parametrize("route", sorted(ROUTES))
@pytest.mark.parametrize("caller", sorted(CALLERS))
def test_a_refusal_is_logged_as_fixed_text(api, caller, route):
    who, where = CALLERS[caller], ROUTES[route]
    client = TestClient(main.app, client=(who.peer, 50000))
    with watching() as seen:
        _, answered = refuse(client, where, who.headers)

    assert answered == where.allowed
    records = limiter_records(seen.records)
    assert [(r.levelno, r.getMessage()) for r in records] == [(logging.WARNING, REFUSAL)]
    assert all(not r.args for r in records)
    forbidden = [*who.forbidden, *where.forbidden, where.path]
    assert [w for r in records for w in forbidden if w in written(r)] == []
    assert leaks(seen, [*who.forbidden, *where.forbidden]) == []


def test_the_refusals_are_counted_by_the_address_they_were_logged_without(api):
    """The edge's visitor and an IPv6 network are what is counted, so the tests above
    refused requests under those keys."""
    route = ROUTES["default limit"]
    edge = CALLERS["edge"]
    client = TestClient(main.app, client=(edge.peer, 50000))
    refuse(client, route, edge.headers)
    other_visitor = {**edge.headers, "X-ES-Visitor-IP": "192.0.2.78"}
    assert client.get(route.path, headers=other_visitor).status_code == 200

    ipv6 = CALLERS["ipv6"]
    refuse(TestClient(main.app, client=(ipv6.peer, 50000)), route, {})
    same_network = TestClient(main.app, client=("2001:db8:aa:bb::1", 50000))
    assert same_network.get(route.path).status_code == 429
    other_network = TestClient(main.app, client=("2001:db8:aa:bc::1", 50000))
    assert other_network.get(route.path).status_code == 200


def test_a_root_handler_writes_each_refusal_without_its_values(api):
    """What a single logging.basicConfig() call would print: the refusal, and nothing of the request."""
    stream = io.StringIO()
    handler = logging.StreamHandler(stream)
    handler.setFormatter(logging.Formatter(logging.BASIC_FORMAT))
    root = logging.getLogger()
    level = root.level
    root.setLevel(logging.WARNING)
    root.addHandler(handler)
    try:
        for who in CALLERS.values():
            for where in ROUTES.values():
                refuse(TestClient(main.app, client=(who.peer, 50000)), where, who.headers)
    finally:
        root.removeHandler(handler)
        root.setLevel(level)

    lines = stream.getvalue().splitlines()
    assert lines.count(f"WARNING:{LIMITER}:{REFUSAL}") == len(CALLERS) * len(ROUTES)
    forbidden = [w for who in CALLERS.values() for w in who.forbidden] + [EXTENSION_ID, STATUS_PATH, BATCH_PATH]
    assert [w for w in forbidden if w in stream.getvalue()] == []


# --- each of the limiter's messages -------------------------------------------


def _limiter_source() -> List[Tuple[str, ast.Module]]:
    folder = Path(slowapi.__file__).parent
    return [(path.name, ast.parse(path.read_text(encoding="utf-8"))) for path in sorted(folder.glob("*.py"))]


def limiter_calls() -> List[Tuple[str, int, str, str, int]]:
    """Each call slowapi makes on its logger: file, line, method, message, number of arguments."""
    calls = []
    for name, tree in _limiter_source():
        for node in ast.walk(tree):
            if (
                isinstance(node, ast.Call)
                and isinstance(node.func, ast.Attribute)
                and node.func.attr in LEVELS
                and isinstance(node.func.value, ast.Attribute)
                and node.func.value.attr == "logger"
            ):
                message = node.args[0]
                assert isinstance(message, ast.Constant) and isinstance(message.value, str)
                calls.append((name, node.lineno, node.func.attr, message.value, len(node.args) - 1))
    return calls


CALLS = limiter_calls()


def test_slowapi_logs_these_messages_on_its_own_logger_only():
    loggers, module_level = set(), []
    for name, tree in _limiter_source():
        for node in ast.walk(tree):
            if not (isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute)):
                continue
            if node.func.attr == "getLogger":
                loggers.add(ast.literal_eval(node.args[0]))
            elif isinstance(node.func.value, ast.Name) and node.func.value.id == "logging" and node.func.attr in LEVELS:
                module_level.append(f"{name}:{node.lineno}")
    assert loggers == {LIMITER}
    assert module_level == []
    assert {message for *_, message, _ in CALLS} == set(log_safety.LIMITER_MESSAGES)
    # The storage fallback is also logged through the deprecated warn().
    assert "warn" in {method for _, _, method, _, _ in CALLS}


@pytest.mark.parametrize("call", CALLS, ids=[f"{c[0]}:{c[1]}:{c[2]}" for c in CALLS])
def test_each_of_slowapis_messages_is_written_as_fixed_text(call):
    _, _, method, message, count = call
    values = [CALLERS["ipv4"].counted, STATUS_PATH, ERROR_TEXT][:count] + [ERROR_TEXT] * max(0, count - 3)
    logger = logging.getLogger(LIMITER)
    with watching() as seen:
        if method == "exception":
            try:
                raise RuntimeError(f"{ERROR_TEXT} {CALLERS['ipv4'].counted}")
            except RuntimeError:
                logger.exception(message, *values)
        else:
            getattr(logger, method)(message, *values)

    (record,) = limiter_records(seen.records)
    assert record.levelno == LEVELS[method]
    assert record.getMessage() == log_safety.LIMITER_MESSAGES[message]
    assert not record.args
    text = written(record)
    assert [v for v in (*values, ERROR_TEXT, CALLERS["ipv4"].counted) if v in text] == []
    if method == "exception":
        assert "Traceback (most recent call last)" in text and "RuntimeError" in text
    assert leaks(seen, [*values, ERROR_TEXT]) == []


@pytest.mark.parametrize(
    "message, values",
    [
        ("ratelimit %s exceeded for %s", ("100 per 1 minute", "192.0.2.44")),
        ("ratelimit exceeded for 192.0.2.44", ()),
        (RuntimeError("192.0.2.44"), ()),
        ({"key": "192.0.2.44"}, ()),
    ],
    ids=["unknown template", "values in the text", "an exception", "not text"],
)
def test_any_other_message_is_written_as_the_fallback(message, values):
    with watching() as seen:
        logging.getLogger(LIMITER).warning(message, *values)
    (record,) = limiter_records(seen.records)
    assert record.getMessage() == log_safety.LIMITER_OTHER
    assert not record.args
    assert "192.0.2.44" not in written(record)


def test_configure_puts_one_filter_on_the_limiter_and_adds_no_handler():
    logger, root = logging.getLogger(LIMITER), logging.getLogger()
    handlers, root_handlers = list(logger.handlers), list(root.handlers)
    for _ in range(3):
        log_safety.configure()
    assert sum(isinstance(f, log_safety.LimiterText) for f in logger.filters) == 1
    assert logger.handlers == handlers and root.handlers == root_handlers


# --- the responses ------------------------------------------------------------


def _answer(response) -> tuple:
    headers = sorted((k.lower(), v) for k, v in response.headers.items() if k.lower() != "date")
    return response.status_code, response.json(), headers


def _answers() -> list:
    main.limiter.reset()
    answers = []
    for route in sorted(ROUTES):
        where = ROUTES[route]
        client = TestClient(main.app, client=(CALLERS["ipv4"].peer, 50000))
        allowed = client.request(where.method, where.path, json=where.body)
        refused, answered = refuse(client, where, {})
        answers.append((route, answered + 1, _answer(allowed), _answer(refused)))
    return answers


def test_the_responses_are_the_same_with_the_filter_and_without_it(api):
    logger = logging.getLogger(LIMITER)
    with_filter = _answers()
    logger.removeFilter(log_safety.LIMITER_TEXT)
    try:
        without_filter = _answers()
    finally:
        log_safety.configure()
    assert with_filter == without_filter

    refusals = {route: refused[:2] for route, _, _, refused in with_filter}
    assert refusals == {
        "default limit": (429, {"error": "Rate limit exceeded: 100 per 1 minute"}),
        "route limit": (429, {"detail": "Rate limit exceeded"}),
    }
    for _, _, allowed, refused in with_filter:
        assert allowed[0] == 200
        for headers in (allowed[2], refused[2]):
            assert not [k for k, _ in headers if k.startswith("x-ratelimit") or k == "retry-after"]


# --- the API's own refusals ---------------------------------------------------


class _Prod:
    def is_prod(self):
        return True


@pytest.fixture
def anonymous_scans(api, monkeypatch, tmp_path):
    """Production's anonymous limits, an empty database, and the scan never started."""
    monkeypatch.setattr(main, "get_settings", lambda: _Prod())
    monkeypatch.setattr(main, "db", Database(str(tmp_path / "scan.db")))
    monkeypatch.setattr(main, "RESULTS_DIR", tmp_path)
    monkeypatch.setattr(main, "deep_scan_usage", {})
    monkeypatch.setattr(main, "_last_deep_scan_at", {})
    monkeypatch.setattr(main, "ANONYMOUS_SCAN_COOLDOWN_SECONDS", 180)

    async def _not_started(*_args, **_kwargs):
        raise AssertionError("a refused request started a scan")

    monkeypatch.setattr(main, "run_analysis_workflow", _not_started)


@pytest.mark.parametrize("refusal", ["cooldown", "daily limit"])
@pytest.mark.parametrize("caller", sorted(CALLERS))
def test_the_apis_own_refusals_write_no_address(anonymous_scans, caller, refusal):
    who = CALLERS[caller]
    key = f"ip:{who.counted}"
    now = datetime.now(timezone.utc)
    if refusal == "cooldown":
        main._last_deep_scan_at[key] = now
    else:
        main.deep_scan_usage[key] = {now.strftime("%Y-%m-%d"): 1}
    client = TestClient(main.app, client=(who.peer, 50000))
    with watching() as seen:
        response = client.post("/api/scan/trigger", json={"url": STORE_URL}, headers=who.headers)

    assert response.status_code == 429
    expected = {"cooldown": "SCAN_COOLDOWN", "daily limit": "DAILY_DEEP_SCAN_LIMIT"}[refusal]
    assert response.json()["detail"]["error_code"] == expected
    assert [w for w in who.forbidden if w in response.text] == []
    assert leaks(seen, [*who.forbidden, EXTENSION_ID]) == []
