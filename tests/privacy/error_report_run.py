"""Scans with the error reporter on, keeping everything it would send.

usage: python -I tests/privacy/error_report_run.py <repository> <out.json>

The API starts its reporter as it does in production. The reporter's transport
keeps each envelope in memory, serialized as it would be sent, instead of
sending it, so nothing leaves this machine; every other outside connection is
refused and listed. The scans are
the marker suite's: a store scan, an upload, two that fail, a route that
raises, a path that matches no route and a request that fails validation.
"""

import json
import logging
import sys
import tempfile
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

# Importing the suite imports the API, which starts the reporter.
from tests.privacy import test_scan_outputs as suite  # noqa: E402
from tests.privacy.markers import MARK, marked_package, watching  # noqa: E402
from tests.provider_stub import ACCEPTED_SECTIONS, ACCEPTED_SUMMARY, ProviderStub, narrating  # noqa: E402

RAISING_ROUTE = "/api/privacy-check/{item}"


def _raising(item: str):
    raise RuntimeError(f"{MARK['message']} {item}")


def main() -> None:
    out = Path(sys.argv[2])
    assert sentry_sdk.get_client().is_active(), "the reporter did not start"
    suite.main.app.add_api_route(RAISING_ROUTE, _raising, methods=["GET"])
    query = {"q": MARK["request"], "token": MARK["token"]}
    works, statuses, attempts = [], {}, []
    with ProviderStub(narrating(ACCEPTED_SUMMARY, ACCEPTED_SECTIONS)) as stub:
        runs = {
            "store": ("store", None),
            "upload": ("upload", None),
            "analyzer raises": (
                "upload",
                lambda mp: mp.setattr(suite.PermissionsAnalyzer, "analyze", suite._raise),
            ),
            "governance raises": (
                "upload",
                lambda mp: mp.setattr(suite.RulesEngine, "evaluate", suite._raise),
            ),
        }
        for name, (route, patch) in runs.items():
            work = Path(tempfile.mkdtemp(prefix="reporter-"))
            works.append(str(work))
            # Production counts each user's scans per day in memory; each run starts at zero.
            suite.main.deep_scan_usage.clear()
            suite.main._last_deep_scan_at.clear()
            with suite.service(work, "langgraph", stub) as (api, mp, refused), watching():
                if patch is not None:
                    patch(mp)
                if route == "store":
                    scan_id = suite.STORE_IDS[0]
                    api.post("/api/scan/trigger", json={"url": suite.store_url(scan_id)}, headers=suite.HEADERS)
                else:
                    scan_id = suite.upload(api, marked_package()).json()["extension_id"]
                statuses[name] = suite.status_of(api, scan_id)
                suite.read_everything(api, scan_id)
                if name == "store":
                    statuses["raising route"] = api.get(
                        f"/api/privacy-check/{MARK['request']}", params=query, headers=suite.HEADERS
                    ).status_code
                    statuses["no route"] = api.get(
                        f"/api/{MARK['request']}/{MARK['file']}", params=query, headers=suite.HEADERS
                    ).status_code
                    statuses["validation"] = api.post(
                        "/api/scan/trigger", json={"url": [MARK["request"]]}, params=query, headers=suite.HEADERS
                    ).status_code
            attempts += refused
        stub_url = stub.url
    sentry_sdk.flush()

    items = []
    for envelope in ENVELOPES:
        for item in envelope.items:
            payload = item.payload.json if item.payload.json is not None else item.payload.get_bytes().decode("utf-8", "replace")
            items.append({"envelope": envelope.headers, "type": item.type, "headers": item.headers, "payload": payload})
    out.write_text(
        json.dumps(
            {
                "items": items,
                "serialized": [envelope.serialize().decode("utf-8") for envelope in ENVELOPES],
                "package": str(Path(suite.main.__file__).resolve().relative_to(ROOT)),
                "release": sentry_sdk.get_client().options.get("release"),
                "loggers": sorted(logging.root.manager.loggerDict),
                "statuses": statuses,
                "works": works,
                "stub": stub_url,
                "refused": attempts,
            },
            default=str,
            sort_keys=True,
        )
    )


main()
