"""Log records with the error reporter on, keeping each envelope as it would be sent.

usage: python -I tests/privacy/reporter_records_run.py <repository> <out.json>

The API starts as the start script starts it: uvicorn's Config sets up logging,
then the app is loaded, with ENV=prod and a placeholder SENTRY_DSN, so the
reporter starts with the service's own options and integrations. Its transport
keeps each envelope, serialized as it would be sent, instead of sending it;
every outside connection is refused and listed.

Markers go in a %-argument, an f-string message, an extra field and an
exception's message, logged by this package's logger and by a library's, inside
a request and outside one. health_check's own line logs an exception whose
message holds a marker in both places. A later event in each place carries the
earlier records as breadcrumbs.
"""

import asyncio
import json
import logging
import sys
from pathlib import Path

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

import uvicorn  # noqa: E402

from tests.privacy.markers import MARK, STORE_IDS  # noqa: E402
from tests.provider_stub import outside_network_refused  # noqa: E402

OURS = logging.getLogger("extension_shield.api.main")
LIBRARY = logging.getLogger("httpx")
COMPARE = logging.getLogger("extension_shield.pipeline.compare")
ROUTE = "/api/reporter-check/{item}"


def _four(logger, where):
    """The markers in a %-argument, an f-string, an extra field and an exception's message."""
    logger.error("Lookup failed: %s", f"{MARK['request']} {where}")
    logger.error(f"Lookup failed: {MARK['query']} {where}")
    logger.error("Lookup failed", extra={"detail": f"{MARK['token']} {where}"})
    try:
        raise RuntimeError(f"{MARK['message']} {where}")
    except RuntimeError:
        logger.exception("Lookup failed")


def _records(where):
    """Records only a breadcrumb keeps, then the four markers from each logger."""
    OURS.warning("Retrying: %s", f"{MARK['upload']} {where}")
    COMPARE.warning("[PIPELINE_COMPARE] %s", json.dumps({"scan": STORE_IDS[0], "where": where}))
    _four(OURS, where)
    _four(LIBRARY, where)


def _flags_fail():
    raise RuntimeError(f"{MARK['setting']} feature flags unavailable")


def main() -> None:
    out = Path(sys.argv[2])
    config = uvicorn.Config(
        "extension_shield.api.main:app", host="0.0.0.0", port=8007, forwarded_allow_ips="*"
    )
    with outside_network_refused() as refused:
        config.load()
        from extension_shield.api import main as api_main
        from starlette.testclient import TestClient

        client = sentry_sdk.get_client()
        assert client.is_active(), "the reporter did not start"
        api_main.get_feature_flags = _flags_fail

        async def _inside(item: str):
            await api_main.health_check()
            _records("inside")
            raise RuntimeError(f"{MARK['storage']} {item}")

        api_main.app.add_api_route(ROUTE, _inside, methods=["GET"])
        api = TestClient(api_main.app, raise_server_exceptions=False)
        statuses = {
            "health": api.get("/health").status_code,
            "inside": api.get(f"/api/reporter-check/{MARK['request']}").status_code,
        }
        asyncio.run(api_main.health_check())
        _records("outside")
        OURS.error("A later failure")
        sentry_sdk.flush()

    out.write_text(
        json.dumps(
            {
                "statuses": statuses,
                "package": str(Path(api_main.__file__).resolve().relative_to(ROOT)),
                "release": client.options.get("release"),
                "levels": {
                    name: logging.getLevelName(logging.getLogger(name).getEffectiveLevel())
                    for name in (OURS.name, LIBRARY.name, COMPARE.name)
                },
                "items": [
                    {"type": item.type, "payload": item.payload.json}
                    for envelope in ENVELOPES
                    for item in envelope.items
                ],
                "serialized": [envelope.serialize().decode("utf-8") for envelope in ENVELOPES],
                "loggers": sorted(logging.root.manager.loggerDict),
                "refused": refused,
            },
            default=str,
            sort_keys=True,
        )
    )


main()
