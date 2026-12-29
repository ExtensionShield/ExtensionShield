"""The address a request's limits are counted under (api/visitor_address.py)."""

import importlib
import logging
from datetime import datetime, timedelta, timezone

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient
from slowapi import Limiter
from slowapi.errors import RateLimitExceeded
from slowapi.middleware import SlowAPIMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

from extension_shield.api import visitor_address as va

main = importlib.import_module("extension_shield.api.main")

SECRET = "t" * va.MIN_EDGE_SECRET_LENGTH
CLOUDFLARE_PEER = "172.70.10.20"
OTHER_PEER = "203.0.113.50"
VISITOR = "198.51.100.7"


def edge(visitor=VISITOR, secret=SECRET):
    """The two headers the edge Worker adds."""
    return {"X-ES-Edge-Auth": secret, "X-ES-Visitor-IP": visitor}


def request_from(peer, headers=None):
    scope = {
        "type": "http",
        "method": "GET",
        "path": "/",
        "query_string": b"",
        "headers": [
            (k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in (headers or {}).items()
        ],
        "client": (peer, 50000) if peer else None,
    }
    return Request(scope)


@pytest.fixture(autouse=True)
def _fresh_notes():
    va._noted.clear()
    yield
    va._noted.clear()


# --- the form an address is counted under ---------------------------------


@pytest.mark.parametrize(
    "address, counted",
    [
        ("198.51.100.7", "198.51.100.7"),
        (" 198.51.100.7 ", "198.51.100.7"),
        ("::ffff:198.51.100.7", "198.51.100.7"),
        ("2001:db8:12:34:aaaa:bbbb:cccc:dddd", "2001:db8:12:34::/64"),
        ("2001:db8:12:34::1", "2001:db8:12:34::/64"),
        ("testclient", "testclient"),
        ("", "unknown"),
        (None, "unknown"),
    ],
)
def test_counting_address(address, counted):
    assert va.counting_address(address) == counted


def test_one_ipv6_network_is_one_visitor_and_the_next_network_is_another():
    same = {va.counting_address(f"2001:db8:12:34::{host:x}") for host in range(1, 50)}
    assert same == {"2001:db8:12:34::/64"}
    assert va.counting_address("2001:db8:12:35::1") != va.counting_address("2001:db8:12:34::1")


# --- Cloudflare's published ranges -----------------------------------------


@pytest.mark.parametrize(
    "address",
    [
        "173.245.48.1",
        "172.64.0.1",
        "172.71.255.254",
        "162.159.1.1",
        "104.27.255.1",
        "2606:4700::1",
        "2a06:98c7::1",
    ],
)
def test_inside_cloudflares_ranges(address):
    assert va.from_cloudflare(address)


@pytest.mark.parametrize(
    "address",
    [
        "172.63.255.255",
        "172.72.0.1",
        "104.28.0.1",
        "203.0.113.50",
        "10.0.0.5",
        "127.0.0.1",
        "2a06:98c8::1",
        "testclient",
        "",
        None,
    ],
)
def test_outside_cloudflares_ranges(address):
    assert not va.from_cloudflare(address)


def test_the_range_list_is_the_published_one():
    assert [n.version for n in va.CLOUDFLARE_NETWORKS].count(4) == 15
    assert [n.version for n in va.CLOUDFLARE_NETWORKS].count(6) == 7


# --- the shared secret ------------------------------------------------------


def test_secret_is_read_from_the_environment():
    assert va.edge_secret_from_env({}) is None
    assert va.edge_secret_from_env({va.EDGE_SECRET_ENV: "   "}) is None
    assert va.edge_secret_from_env({va.EDGE_SECRET_ENV: f" {SECRET}\n"}) == SECRET


def test_a_short_secret_is_refused(caplog):
    with caplog.at_level(logging.WARNING, logger=va.logger.name):
        assert (
            va.edge_secret_from_env({va.EDGE_SECRET_ENV: "t" * (va.MIN_EDGE_SECRET_LENGTH - 1)})
            is None
        )
    assert va.EDGE_SECRET_ENV in caplog.text
    assert "ttt" not in caplog.text  # the value is never logged


# --- which address a request is counted under -------------------------------


def test_the_edge_reports_the_visitor():
    assert va.visitor_address(request_from(CLOUDFLARE_PEER, edge()), SECRET) == VISITOR


def test_an_ipv6_visitor_is_counted_by_network():
    request = request_from(CLOUDFLARE_PEER, edge("2001:db8:12:34:aaaa:bbbb:cccc:dddd"))
    assert va.visitor_address(request, SECRET) == "2001:db8:12:34::/64"


def test_header_names_are_not_case_sensitive():
    headers = {"x-es-edge-auth": SECRET, "x-es-visitor-ip": VISITOR}
    assert va.visitor_address(request_from(CLOUDFLARE_PEER, headers), SECRET) == VISITOR


def test_without_a_configured_secret_the_header_is_never_read():
    for secret in (None, ""):
        assert va.visitor_address(request_from(CLOUDFLARE_PEER, edge()), secret) == CLOUDFLARE_PEER
        assert (
            va.visitor_address(request_from(CLOUDFLARE_PEER, edge(secret="")), secret)
            == CLOUDFLARE_PEER
        )


def test_the_right_secret_from_outside_cloudflare_is_not_enough():
    assert va.visitor_address(request_from(OTHER_PEER, edge()), SECRET) == OTHER_PEER
    assert va.visitor_address(request_from("testclient", edge()), SECRET) == "testclient"


@pytest.mark.parametrize("offered", ["", "wrong", SECRET[:-1], SECRET + "t", SECRET.upper()])
def test_a_cloudflare_address_without_the_right_secret_is_not_enough(offered):
    assert (
        va.visitor_address(request_from(CLOUDFLARE_PEER, edge(secret=offered)), SECRET)
        == CLOUDFLARE_PEER
    )


def test_no_secret_header_at_all():
    request = request_from(
        CLOUDFLARE_PEER, {"X-ES-Visitor-IP": VISITOR, "CF-Connecting-IP": VISITOR}
    )
    assert va.visitor_address(request, SECRET) == CLOUDFLARE_PEER


@pytest.mark.parametrize(
    "visitor", ["", "not-an-address", "198.51.100.7:443", "198.51.100.7, 203.0.113.9"]
)
def test_an_unusable_visitor_address_falls_back_to_the_connection(visitor):
    assert (
        va.visitor_address(request_from(CLOUDFLARE_PEER, edge(visitor)), SECRET) == CLOUDFLARE_PEER
    )


def test_no_connection_information():
    assert va.visitor_address(request_from(None, edge()), SECRET) == "unknown"
    assert va.visitor_address(request_from(None)) == "unknown"


def test_a_secret_that_does_not_match_is_noted_once_and_never_logged(caplog):
    with caplog.at_level(logging.WARNING, logger=va.logger.name):
        for _ in range(3):
            va.visitor_address(request_from(CLOUDFLARE_PEER, edge(secret="w" * 40)), SECRET)
    assert len(caplog.records) == 1
    assert va.EDGE_SECRET_ENV in caplog.text
    assert "www" not in caplog.text and SECRET not in caplog.text


def test_the_first_reported_visitor_is_announced_once_without_the_address(capsys):
    for _ in range(3):
        va.visitor_address(request_from(CLOUDFLARE_PEER, edge()), SECRET)
    out = capsys.readouterr().out
    assert out.count("\n") == 1
    assert VISITOR not in out and SECRET not in out


# --- wired into the API -----------------------------------------------------


class _Prod:
    def is_prod(self):
        return True


@pytest.fixture
def prod_with_edge(monkeypatch):
    monkeypatch.setattr(main, "get_settings", lambda: _Prod())
    monkeypatch.setattr(main, "EDGE_SECRET", SECRET)
    monkeypatch.setattr(main, "deep_scan_usage", {})


def _spend_todays_scan(key):
    now = datetime.now(timezone.utc)
    days = {(now + timedelta(days=offset)).strftime("%Y-%m-%d"): 1 for offset in (0, 1)}
    main.deep_scan_usage[key] = days


def _allowance(client, headers=None):
    body = client.get("/api/limits/deep-scan", headers=headers or {}).json()
    return body["used"], body["remaining"]


def test_anonymous_limits_follow_the_visitor_not_the_proxy(prod_with_edge):
    _spend_todays_scan(f"ip:{VISITOR}")
    client = TestClient(main.app, client=(CLOUDFLARE_PEER, 50000))

    assert _allowance(client, edge(VISITOR)) == (1, 0)
    # Someone else arriving through the same proxy address still has their scan.
    assert _allowance(client, edge("198.51.100.99")) == (0, 1)
    # So does the extension's larger share of the visitor's count.
    assert _allowance(client, {**edge(VISITOR), "X-ES-Client": "extension"}) == (1, 2)


def test_a_direct_caller_cannot_borrow_or_escape_an_allowance(prod_with_edge):
    _spend_todays_scan(f"ip:{OTHER_PEER}")
    client = TestClient(main.app, client=(OTHER_PEER, 50000))

    # The headers are ignored, even with the right secret: counted as itself.
    assert _allowance(client, edge("198.51.100.99")) == (1, 0)
    assert _allowance(client) == (1, 0)


def test_a_wrong_secret_from_a_cloudflare_address_counts_as_the_connection(prod_with_edge):
    _spend_todays_scan(f"ip:{CLOUDFLARE_PEER}")
    client = TestClient(main.app, client=(CLOUDFLARE_PEER, 50000))

    assert _allowance(client, edge("198.51.100.99", secret="w" * 40)) == (1, 0)


def test_with_no_secret_configured_nothing_changes(prod_with_edge, monkeypatch):
    monkeypatch.setattr(main, "EDGE_SECRET", None)
    _spend_todays_scan(f"ip:{CLOUDFLARE_PEER}")
    client = TestClient(main.app, client=(CLOUDFLARE_PEER, 50000))

    assert _allowance(client, edge()) == (1, 0)


def test_signed_in_limits_stay_per_account(prod_with_edge):
    request = request_from(CLOUDFLARE_PEER, edge())
    request.state.user_id = "user-1"
    assert main._get_rate_limit_key(request) == "user:user-1"
    assert main._get_rate_limit_key(request_from(CLOUDFLARE_PEER, edge())) == f"ip:{VISITOR}"


def test_request_limits_use_the_same_address(prod_with_edge):
    assert main.limiter is not None and main.limiter._key_func is main._counted_address

    app = FastAPI()
    app.state.limiter = Limiter(key_func=main._counted_address, default_limits=["1/minute"])
    app.add_middleware(SlowAPIMiddleware)

    @app.exception_handler(RateLimitExceeded)
    async def _limited(_request, _exc):
        return JSONResponse(status_code=429, content={})

    @app.get("/ping")
    async def _ping():
        return {}

    client = TestClient(app, client=(CLOUDFLARE_PEER, 50000))
    assert client.get("/ping", headers=edge(VISITOR)).status_code == 200
    assert client.get("/ping", headers=edge(VISITOR)).status_code == 429
    # A second visitor through the same proxy address has their own count.
    assert client.get("/ping", headers=edge("198.51.100.99")).status_code == 200
    # Without the secret the request is counted as the proxy address itself.
    assert client.get("/ping").status_code == 200
    assert client.get("/ping", headers={"X-ES-Visitor-IP": "198.51.100.123"}).status_code == 429
