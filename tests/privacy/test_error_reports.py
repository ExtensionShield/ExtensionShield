"""What the error reporter may send: types, frames, route templates and code places, never values.

The event and breadcrumb filters are tested on their own, then with the
reporter started as production starts it and a transport that keeps every
envelope in memory, serialized as it would be sent: on real scans
(``error_report_run.py``), and on log records that carry markers, from this
package's logger and a library's, inside a request and outside one
(``reporter_records_run.py``). Nothing a scan, a request or a log record
carried reaches an envelope.
"""

import json
import logging
import os
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path

import pytest
from sentry_sdk.envelope import Envelope

from extension_shield.api import error_reports as reports
from extension_shield.api.error_reports import UNMATCHED, before_breadcrumb, before_send, options
from tests.privacy.markers import ADDRESS, MARK, STORE_IDS

ROOT = Path(__file__).resolve().parents[2]
HERE = Path(__file__).parent
DSN = "https://publickey@reporter.invalid/1"
ENVIRONMENT = ("PATH", "HOME", "TMPDIR", "LANG", "LC_ALL", "LC_CTYPE", "SYSTEMROOT")
URL = f"https://chromewebstore.google.com/detail/notes/{STORE_IDS[0]}?{MARK['query']}=1"
NOW = datetime(2026, 12, 21, 16, 0, tzinfo=timezone.utc)
HEALTH = "error log record from extension_shield.api.main at main.health_check, line 3936"
CRUMB_KEYS = {"type", "category", "level", "message", "timestamp"}
ROUTE = "/api/reporter-check/{item}"


def _frame(**more):
    return {"filename": "extension_shield/api/main.py", "function": "f", "lineno": 7, **more}


def _record(name, level=logging.ERROR, msg="Health check internal error: %s", args=(URL,), **extra):
    record = logging.LogRecord(
        name, level, "extension_shield/api/main.py", 3936, msg, args, None, "health_check"
    )
    record.__dict__.update(extra)
    return record


def test_a_request_keeps_only_its_method():
    request = {
        "method": "post",
        "url": URL,
        "query_string": f"{MARK['query']}=1",
        "headers": {"X-Forwarded-For": ADDRESS, "Authorization": MARK["token"]},
        "cookies": {"session": MARK["token"]},
        "data": {"url": URL},
        "env": {"REMOTE_ADDR": ADDRESS},
    }
    assert before_send({"request": request}, None)["request"] == {"method": "POST"}
    assert before_send({"request": {"method": MARK["request"]}}, None)["request"] == {
        "method": "OTHER"
    }
    assert "request" not in before_send({"request": URL}, None)


@pytest.mark.parametrize(
    "info, kept",
    [
        ({"source": "route"}, True),
        ({"source": "component"}, True),
        ({"source": "url"}, False),
        (None, False),
    ],
)
def test_a_transaction_named_by_its_url_becomes_unmatched(info, kept):
    event = {"transaction": f"/api/{MARK['request']}/x"}
    if info is not None:
        event["transaction_info"] = info
    sent = before_send(dict(event), None)
    if kept:
        assert sent["transaction"] == event["transaction"]
    else:
        assert sent["transaction"] == UNMATCHED and sent["transaction_info"] == {"source": "custom"}
    assert "transaction" not in before_send({}, None)


def test_an_exception_keeps_its_type_and_frames_and_loses_its_text_and_locals():
    frames = [
        _frame(context_line="x = 1", vars={"url": URL}),
        _frame(vars={"path": MARK["storage"]}),
    ]
    event = {
        "exception": {
            "values": [
                {
                    "type": "RuntimeError",
                    "module": None,
                    "value": f"{MARK['message']} {URL}",
                    "mechanism": {"type": "logging", "handled": True},
                    "stacktrace": {"frames": frames},
                }
            ]
        },
        "threads": {
            "values": [{"stacktrace": {"frames": [_frame(vars={"token": MARK["token"]})]}}]
        },
    }
    sent = json.dumps(before_send(event, None))
    for word in (MARK["message"], MARK["storage"], MARK["token"], STORE_IDS[0]):
        assert word not in sent
    value = json.loads(sent)["exception"]["values"][0]
    assert value["type"] == "RuntimeError" and value["mechanism"] == {
        "type": "logging",
        "handled": True,
    }
    assert value["stacktrace"]["frames"] == [_frame(context_line="x = 1"), _frame()]


@pytest.mark.parametrize(
    "logger", ["extension_shield.api.main", "extension_shield_other", "uvicorn.error", "httpx"]
)
@pytest.mark.parametrize(
    "msg, args",
    [("Health check internal error: %s", (URL,)), (f"Health check internal error: {URL}", ())],
    ids=["argument", "f-string"],
)
def test_a_log_record_is_sent_as_its_logger_level_and_place(logger, msg, args):
    record = _record(logger, msg=msg, args=args, detail=MARK["token"])
    event = {
        "logger": logger,
        "level": "error",
        "logentry": {"message": msg, "formatted": record.getMessage(), "params": list(args)},
        "extra": {"detail": MARK["token"]},
        "message": URL,
    }
    sent = before_send(event, {"log_record": record})
    assert sent["logentry"] == {"message": HEALTH.replace("extension_shield.api.main", logger)}
    assert sent["logger"] == logger and "extra" not in sent and "message" not in sent
    assert [word for word in (URL, MARK["token"], STORE_IDS[0]) if word in json.dumps(sent)] == []


def test_a_message_that_is_not_a_log_record_is_not_sent():
    for event in (
        {"message": URL, "level": "info"},
        {"logentry": {"message": "%s", "formatted": URL, "params": [URL]}},
    ):
        sent = before_send(dict(event), {})
        assert sent["logentry"] == {"message": reports.NOT_A_RECORD} and "message" not in sent
    assert "logentry" not in before_send({}, None)


@pytest.mark.parametrize(
    "level, name",
    [
        (logging.CRITICAL, "fatal"),
        (logging.ERROR + 5, "error"),
        (logging.WARNING, "warning"),
        (logging.INFO, "info"),
        (logging.DEBUG, "debug"),
        (1, "debug"),
    ],
)
def test_a_record_text_names_its_level(level, name):
    assert reports.record_text(_record("httpx", level=level)).startswith(
        f"{name} log record from httpx at "
    )


def test_a_record_text_holds_names_from_the_code_only():
    assert reports.record_text(_record("extension_shield.api.main")) == HEALTH
    record = _record(f"extension_shield.api.{MARK['name']} {URL}")
    record.module, record.funcName, record.lineno = f"{MARK['file']}.js", None, 10**9
    assert (
        reports.record_text(record)
        == "error log record from <logger> at <module>.<function>, line 0"
    )
    assert reports.RECORD.fullmatch(reports.record_text(record)) and reports.RECORD.fullmatch(
        HEALTH
    )


def test_a_breadcrumb_is_this_package_record_as_its_fixed_text():
    record = _record("extension_shield.api.main", detail=MARK["token"])
    crumb = {
        "type": "log",
        "level": "error",
        "category": record.name,
        "message": record.getMessage(),
        "data": {"detail": MARK["token"]},
        "timestamp": NOW,
    }
    assert before_breadcrumb(dict(crumb), {"log_record": record}) == {
        "type": "log",
        "category": "extension_shield.api.main",
        "level": "error",
        "message": HEALTH,
        "timestamp": NOW,
    }
    assert (
        before_breadcrumb(dict(crumb, category="httpx"), {"log_record": _record("httpx")}) is None
    )
    assert (
        before_breadcrumb(
            {"category": "httplib", "data": {"url": URL}}, {"httplib_response": object()}
        )
        is None
    )
    assert before_breadcrumb(dict(crumb), None) is None
    assert before_breadcrumb(URL, {"log_record": record}) is None  # type: ignore[arg-type]


def test_breadcrumbs_on_an_event_are_sent_only_as_fixed_text():
    kept = {
        "type": "log",
        "category": "extension_shield.api.main",
        "level": "error",
        "message": HEALTH,
        "timestamp": "2026-12-21T16:00:00.000000Z",
    }
    crumbs = [
        dict(kept, data={"url": URL}),
        {"category": "extension_shield.api.main", "message": f"Health check internal error: {URL}"},
        {"category": "extension_shield.access", "message": HEALTH},
        {"category": "httpx", "message": "error log record from httpx at _client._send, line 1"},
        {"category": "extension_shield.api.main", "message": f"{HEALTH} {URL}"},
        {"category": "httplib", "data": {"url": URL}},
        dict(kept, timestamp=URL),
        URL,
    ]
    sent = before_send({"breadcrumbs": {"values": crumbs}}, None)
    assert sent["breadcrumbs"]["values"] == [
        kept,
        {k: v for k, v in kept.items() if k != "timestamp"},
    ]
    assert "breadcrumbs" not in before_send({"breadcrumbs": [URL]}, None)


def test_extra_fields_are_not_sent():
    assert "extra" not in before_send({"extra": {"sys.argv": [URL], "path": MARK["storage"]}}, None)


def test_the_reporter_module_comes_from_this_checkout():
    assert Path(reports.__file__).resolve().is_relative_to(ROOT / "src")


def test_the_reporter_options():
    assert options() == {
        "send_default_pii": False,
        "include_local_variables": False,
        "max_request_body_size": "never",
        "before_send": before_send,
        "before_breadcrumb": before_breadcrumb,
        "trace_propagation_targets": [],
        "debug": False,
    }


# --- the reporter started as production starts it ---------------------------------------


def _reporter_run(runner, work, **settings):
    storage = work / "storage"
    storage.mkdir()
    env = {name: os.environ[name] for name in ENVIRONMENT if name in os.environ}
    env.update(
        PYTHON_DOTENV_DISABLED="1",
        ENV="prod",
        SENTRY_DSN=DSN,
        CORS_ORIGINS="https://extensionshield.com",
        EXTENSION_STORAGE_PATH=str(storage),
        DATABASE_PATH=str(storage / "import.db"),
        **settings,
    )
    out = work / "sent.json"
    # Outside any git checkout, the reporter finds no release, as no setting here names one.
    done = subprocess.run(
        [sys.executable, "-I", str(HERE / runner), str(ROOT), str(out)],
        cwd=work,
        env=env,
        capture_output=True,
        text=True,
        timeout=900,
        check=False,
    )
    assert done.returncode == 0, done.stderr[-4000:]
    sent = json.loads(out.read_text())
    assert sent["package"] == "src/extension_shield/api/main.py"
    assert sent["release"] is None
    sent["stderr"] = done.stderr
    return sent


@pytest.fixture(scope="module")
def sent(tmp_path_factory):
    return _reporter_run("error_report_run.py", tmp_path_factory.mktemp("reporter"))


@pytest.fixture(scope="module")
def records(tmp_path_factory):
    return _reporter_run("reporter_records_run.py", tmp_path_factory.mktemp("records"))


@pytest.fixture(scope="module")
def calls(tmp_path_factory):
    return _reporter_run(
        "reporter_safeguards_run.py", tmp_path_factory.mktemp("calls"), SENTRY_DEBUG="1"
    )


def _events(run):
    return [item["payload"] for item in run["items"] if item["type"] == "event"]


def _place(text, logger):
    match = reports.RECORD.fullmatch(text)
    assert match and match["logger"] == logger, text
    return match["logger"], match["module"], match["function"]


def _log_places(run):
    return [
        (_place(e["logentry"]["message"], e["logger"]), e.get("transaction"))
        for e in _events(run)
        if "logentry" in e
    ]


def _crumb_places(event):
    crumbs = (event.get("breadcrumbs") or {}).get("values") or ()
    for crumb in crumbs:
        assert set(crumb) <= CRUMB_KEYS, crumb
    return [_place(crumb["message"], crumb["category"]) for crumb in crumbs]


@pytest.mark.parametrize("run", ["sent", "records"])
def test_each_envelope_holds_only_events(run, request):
    found = request.getfixturevalue(run)
    assert found["serialized"]
    types = [
        item.type
        for raw in found["serialized"]
        for item in Envelope.deserialize(raw.encode("utf-8")).items
    ]
    assert set(types) == {"event"} and len(types) == len(found["items"])


@pytest.mark.parametrize("run", ["sent", "records"])
def test_no_logger_is_named_by_a_scan_or_a_request(run, request):
    names = "\n".join(request.getfixturevalue(run)["loggers"])
    assert [word for word in (*MARK.values(), *STORE_IDS, ADDRESS) if word in names] == []


def test_the_scans_ran_and_failed_as_they_should(sent):
    assert sent["statuses"] == {
        "store": "completed",
        "upload": "completed",
        "analyzer raises": "failed",
        "governance raises": "failed",
        "raising route": 500,
        "no route": 404,
        "validation": 422,
    }
    assert sent["refused"] == []


def test_nothing_a_scan_or_a_request_carried_is_sent(sent):
    """The DSN's public key goes in each envelope's header: that is how the reporter's own
    service knows the project, so it is the one value of a setting that is sent."""
    text = json.dumps(sent["items"], sort_keys=True)
    serialized = "\n".join(sent["serialized"])
    forbidden = [*MARK.values(), *STORE_IDS, ADDRESS, sent["stub"], *sent["works"]]
    assert [word for word in forbidden if word in text or word in serialized] == []
    assert DSN not in text and DSN not in serialized
    headers = json.dumps([item["envelope"] for item in sent["items"]])
    assert "publickey" in headers and "publickey" not in json.dumps(
        [i["payload"] for i in sent["items"]]
    )


def test_an_event_keeps_the_type_the_frames_and_the_route(sent):
    events = _events(sent)
    raised = [e for e in events if e.get("transaction") == "/api/privacy-check/{item}"]
    assert raised, [e.get("transaction") for e in events]
    for event in raised:
        assert event["request"] == {"method": "GET"}
        assert event["transaction_info"] == {"source": "route"}
        values = event["exception"]["values"]
        assert "RuntimeError" in [value["type"] for value in values]
        frames = [f for value in values for f in value["stacktrace"]["frames"]]
        assert any(f.get("function") == "_raising" for f in frames)
    for event in events:
        assert set(event.get("request") or {}) <= {"method"}
        for value in (event.get("exception") or {}).get("values") or ():
            assert "value" not in value and value.get("type")
            assert all("vars" not in frame for frame in value["stacktrace"]["frames"])
        assert "extra" not in event and "user" not in event


def test_a_failing_scan_is_reported_by_where_it_failed(sent):
    places = {place for place, _ in _log_places(sent)}
    assert (
        "extension_shield.workflow.governance_nodes",
        "governance_nodes",
        "governance_node",
    ) in places
    assert ("extension_shield.api.main", "main", "run_analysis_workflow") in places


def test_breadcrumbs_are_this_package_records_as_fixed_text(sent):
    places = [place for event in _events(sent) for place in _crumb_places(event)]
    assert places
    assert {logger.split(".")[0] for logger, _, _ in places} == {"extension_shield"}


def test_the_records_were_made_where_production_makes_them(records):
    assert records["statuses"] == {"health": 200, "inside": 500}
    assert records["levels"] == {
        "extension_shield.api.main": "WARNING",
        "httpx": "WARNING",
        "extension_shield.pipeline.compare": "WARNING",
    }
    assert records["refused"] == []


def test_no_record_text_reaches_an_envelope(records):
    serialized = "\n".join(records["serialized"])
    assert [word for word in (*MARK.values(), *STORE_IDS) if word in serialized] == []
    assert [
        word for word in (*MARK.values(), *STORE_IDS) if word in json.dumps(records["items"])
    ] == []


def test_each_log_event_names_only_its_logger_level_and_place(records):
    places = _log_places(records)
    health = ("extension_shield.api.main", "main", "health_check")
    assert (health, "/health") in places and (health, ROUTE) in places and (health, None) in places
    for logger in ("extension_shield.api.main", "httpx"):
        for where in (ROUTE, None):
            assert places.count(((logger, "reporter_records_run", "_four"), where)) == 4, (
                logger,
                where,
            )


def test_the_exceptions_keep_their_types_frames_and_route(records):
    raised = [e for e in _events(records) if e.get("exception")]
    for event in raised:
        for value in event["exception"]["values"]:
            assert "value" not in value and value["type"]
            assert all("vars" not in frame for frame in value["stacktrace"]["frames"])
    inside = [e for e in raised if e.get("transaction") == ROUTE]
    assert inside
    assert all(
        e["request"] == {"method": "GET"} and e["transaction_info"] == {"source": "route"}
        for e in inside
    )
    functions = {
        f.get("function")
        for e in raised
        for v in e["exception"]["values"]
        for f in v["stacktrace"]["frames"]
    }
    assert {"_four", "_inside"} <= functions


def test_a_later_event_carries_this_package_records_as_fixed_text(records):
    events = _events(records)
    inside = [e for e in events if e.get("transaction") == ROUTE][-1]
    outside = [e for e in events if "transaction" not in e][-1]
    for event in (inside, outside):
        places = _crumb_places(event)
        assert ("extension_shield.api.main", "main", "health_check") in places
        assert places.count(("extension_shield.api.main", "reporter_records_run", "_four")) == 4
        assert ("extension_shield.api.main", "reporter_records_run", "_records") in places
        assert ("extension_shield.pipeline.compare", "reporter_records_run", "_records") in places
        assert [place for place in places if not place[0].startswith("extension_shield.")] == []


# --- what the reporter adds to outgoing requests, and what it writes itself ---------------

CALLS_ROUTE = "/api/reporter-calls/{item}"
CLIENTS = ("requests", "httpx-sync", "httpx-async", "urllib")
PLACES = ("inside", "inside-traced", "outside")
TRACE_HEADERS = {"sentry-trace", "baggage", "traceparent", "tracestate"}


def test_requests_to_the_api_arrive_with_only_the_headers_sent(calls):
    arrived = {request["place"]: request for request in calls["arrived"]}
    assert set(arrived) == {"inside", "inside-traced"}
    assert arrived["inside"]["sentry-trace"] is None
    assert arrived["inside"]["baggage"] is None
    assert arrived["inside-traced"]["sentry-trace"] == calls["incoming"]["sentry-trace"]
    assert arrived["inside-traced"]["baggage"] == calls["incoming"]["baggage"]


def test_every_outgoing_request_reached_the_local_server(calls):
    assert sorted(seen["path"] for seen in calls["seen"]) == sorted(
        f"/{client}/{place}" for client in CLIENTS for place in PLACES
    )
    assert calls["refused"] == []


@pytest.mark.parametrize("place", PLACES)
def test_no_outgoing_request_carries_a_trace_header(calls, place):
    seen = [s for s in calls["seen"] if s["path"].endswith(f"/{place}")]
    assert len(seen) == len(CLIENTS)
    for request in seen:
        assert not TRACE_HEADERS & set(request["headers"]), request["path"]


def test_the_debug_setting_turns_on_no_reporter_output(calls):
    assert calls["debug_setting"] == "1"
    assert calls["options"] == {"debug": False, "trace_propagation_targets": []}
    reporter_lines = [line for line in calls["stderr"].splitlines() if "[sentry]" in line]
    assert reporter_lines == []


def test_an_error_is_still_sent_with_its_diagnostics(calls):
    assert calls["statuses"] == {"inside": 500, "inside-traced": 500}
    for text in calls["serialized"]:
        assert [item.type for item in Envelope.deserialize(text.encode("utf-8")).items] == ["event"]
    events = _events(calls)
    assert len(events) == 2
    for event in events:
        assert event["transaction"] == CALLS_ROUTE
        assert event["request"] == {"method": "GET"}
        assert "RuntimeError" in [value["type"] for value in event["exception"]["values"]]
        for value in event["exception"]["values"]:
            assert "value" not in value
            assert value["stacktrace"]["frames"]
        assert _place(event["logentry"]["message"], event["logger"]) == (
            "extension_shield.api.main",
            "main",
            "global_exception_handler",
        )
    sent = "\n".join(calls["serialized"])
    for value in MARK.values():
        assert value not in sent
