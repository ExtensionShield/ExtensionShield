"""Outgoing requests and the reporter's own output, with the error reporter on.

usage: python -I tests/privacy/reporter_safeguards_run.py <repository> <out.json>

The API starts as the start script starts it: uvicorn's Config sets up logging,
then the app is loaded, with ENV=prod, a placeholder SENTRY_DSN and SENTRY_DEBUG
as the test sets it. The reporter's transport keeps each envelope, serialized as
it would be sent, instead of sending it. Every outside connection and every
program start is refused and listed. A local server records the headers of every
request it receives.

Requests reach it through requests, httpx (sync and async) and urllib: inside a
request, inside a request that arrives with sentry-trace and baggage headers,
and outside any request. The API keeps the trace headers each of its requests
arrived with, then raises an exception whose message holds a marker.
"""

import asyncio
import json
import logging
import os
import sys
import threading
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path

from starlette.requests import Request

ROOT = Path(sys.argv[1]).resolve()
sys.path[:0] = [str(ROOT / "src"), str(ROOT)]

import sentry_sdk  # noqa: E402
from sentry_sdk.transport import Transport  # noqa: E402

ENVELOPES = []


class Kept(Transport):
    """Keeps each envelope here instead of sending it."""

    def capture_envelope(self, envelope):
        ENVELOPES.append(envelope)

    def flush(self, timeout, callback=None):
        return None

    def kill(self):
        return None


_start = sentry_sdk.init


def _kept_init(*args, **kwargs):
    kwargs["transport"] = Kept
    return _start(*args, **kwargs)


sentry_sdk.init = _kept_init

import httpx  # noqa: E402
import requests  # noqa: E402
import uvicorn  # noqa: E402

from tests.privacy.markers import MARK  # noqa: E402
from tests.provider_stub import outside_network_refused  # noqa: E402

ROUTE = "/api/reporter-calls/{item}"
TRACE_ID = "4bf92f3577b34da6a3ce929d0e0e4736"
INCOMING = {
    "sentry-trace": f"{TRACE_ID}-00f067aa0ba902b7-1",
    "baggage": f"sentry-trace_id={TRACE_ID},sentry-sample_rate=1.0,sentry-sampled=true,vendor=1",
}
SEEN = []
ARRIVED = []
PROGRAMS = []
PROGRAM_STARTS = ("subprocess.Popen", "os.system", "os.posix_spawn", "os.exec", "os.spawn")


def _no_programs(event, args):
    """Refuses and lists every program start."""
    if event in PROGRAM_STARTS:
        PROGRAMS.append(event)
        raise PermissionError("program start refused in this test")


class Recorder(BaseHTTPRequestHandler):
    """Answers every request and keeps its path and headers."""

    def do_GET(self):  # noqa: N802 (the handler's own name)
        SEEN.append({"path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()}})
        body = b"ok"
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        return None


def _sync_calls(base, place):
    """One request each through requests, httpx's client and urllib, with no proxy."""
    session = requests.Session()
    session.trust_env = False
    session.get(f"{base}/requests/{place}", timeout=10).raise_for_status()
    with httpx.Client(trust_env=False, timeout=10) as client:
        client.get(f"{base}/httpx-sync/{place}").raise_for_status()
    opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
    with opener.open(f"{base}/urllib/{place}", timeout=10) as response:
        response.read()


async def _async_call(base, place):
    """One request through httpx's async client, with no proxy."""
    async with httpx.AsyncClient(trust_env=False, timeout=10) as client:
        (await client.get(f"{base}/httpx-async/{place}")).raise_for_status()


def main() -> None:
    out = Path(sys.argv[2])
    server = ThreadingHTTPServer(("127.0.0.1", 0), Recorder)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"
    sys.addaudithook(_no_programs)
    config = uvicorn.Config(
        "extension_shield.api.main:app", host="0.0.0.0", port=8007, forwarded_allow_ips="*"
    )
    with outside_network_refused() as refused:
        config.load()
        from extension_shield.api import main as api_main
        from starlette.testclient import TestClient

        client = sentry_sdk.get_client()
        assert client.is_active(), "the reporter did not start"

        async def _calls(item: str, place: str, request: Request):
            ARRIVED.append(
                {
                    "place": place,
                    "sentry-trace": request.headers.get("sentry-trace"),
                    "baggage": request.headers.get("baggage"),
                }
            )
            _sync_calls(base, place)
            await _async_call(base, place)
            raise RuntimeError(f"{MARK['message']} {item}")

        api_main.app.add_api_route(ROUTE, _calls, methods=["GET"])
        api = TestClient(api_main.app, raise_server_exceptions=False)
        path = f"/api/reporter-calls/{MARK['request']}"
        statuses = {
            "inside": api.get(path, params={"place": "inside"}).status_code,
            "inside-traced": api.get(
                path, params={"place": "inside-traced"}, headers=INCOMING
            ).status_code,
        }
        _sync_calls(base, "outside")
        asyncio.run(_async_call(base, "outside"))
        sentry_sdk.flush()
    server.shutdown()

    out.write_text(
        json.dumps(
            {
                "statuses": statuses,
                "incoming": INCOMING,
                "arrived": ARRIVED,
                "seen": SEEN,
                "package": str(Path(api_main.__file__).resolve().relative_to(ROOT)),
                "release": client.options.get("release"),
                "debug_setting": os.environ.get("SENTRY_DEBUG"),
                "options": {
                    "debug": client.options.get("debug"),
                    "trace_propagation_targets": client.options.get("trace_propagation_targets"),
                },
                "items": [
                    {"type": item.type, "payload": item.payload.json}
                    for envelope in ENVELOPES
                    for item in envelope.items
                ],
                "serialized": [envelope.serialize().decode("utf-8") for envelope in ENVELOPES],
                "loggers": sorted(logging.root.manager.loggerDict),
                "refused": refused,
                "programs": PROGRAMS,
            },
            default=str,
            sort_keys=True,
        )
    )


main()
