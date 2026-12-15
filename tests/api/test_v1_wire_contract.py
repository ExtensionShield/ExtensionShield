"""The v1 wire contract: what published versions of the browser extension read.

Extension versions 1.0.1 (the store version), 1.1.0 and 1.2.0 call the API on
extensionshield.com directly, so these routes and fields must keep working
until v1 is switched off:

- GET  /api/scan/results/{id}   (with X-Prefer-Soft-NotFound)
- POST /api/scan/trigger
- GET  /api/scan/status/{id}
- POST /api/scan/batch-results  (1.2.0)
- GET  /api/recent              (search box)
- GET  /api/scan/icon/{id}

1.0.1 and 1.1.0 label a report from overall_risk or risk_level, and show
"Unknown" without them. 1.2.0 reads the verdict, the assessments and the
finding count. The key snapshots below change only on purpose: a PR that adds
or drops a served key updates them and says so.

A public response must also never carry a number under a score name. The
paths that do today are listed in KNOWN_NUMERIC_SCORES and removed one by one.
"""

import base64
import re
from copy import deepcopy
from unittest.mock import AsyncMock, MagicMock, patch

import pytest
from fastapi.testclient import TestClient

from extension_shield.api import main
from extension_shield.api.database import Database
from tests.api.test_decision_table_fields import _row
from tests.scoring.test_evidence_bundles import BLOCK_STATE, REVIEW_STATE

EXTENSION_ID = REVIEW_STATE["workflow_id"]
UNKNOWN_ID = "p" * 32
STORE_URL = f"https://chromewebstore.google.com/detail/x/{EXTENSION_ID}"
SOFT = {"X-Prefer-Soft-NotFound": "true"}
VERDICTS = ("ALLOW", "NEEDS_REVIEW", "BLOCK")
STATES = {"review": REVIEW_STATE, "block": BLOCK_STATE}
LABELS = {"review": "MEDIUM", "block": "HIGH"}

# Top-level keys of a served report (detail and batch rows alike).
REPORT_KEYS = frozenset(
    {
        "assessments",
        "code_coverage",
        "decision_authority",
        "decision_reasons_v2",
        "decision_table",
        "decision_v2",
        "extension_id",
        "extension_name",
        "extracted_files",
        "extracted_path",
        "final_authority",
        "final_reasons",
        "final_verdict",
        "governance_bundle",
        "governance_verdict",
        "icon_base64",
        "icon_media_type",
        "icon_path",
        "impact_analysis",
        "insufficient_data",
        "manifest",
        "metadata",
        "overall_risk",
        "permissions_analysis",
        "privacy_compliance",
        "publisher_disclosures",
        "report_view_model",
        "risk_and_signals",
        "risk_distribution",
        "risk_level",
        "sast_results",
        "scoring_v2",
        "slug",
        "source",
        "status",
        "store_status",
        "summary",
        "timestamp",
        "total_findings",
        "total_risk_score",
        "url",
        "user_id",
        "visibility",
        "webstore_analysis",
    }
)
STATUS_KEYS = frozenset({"scanned", "status", "extension_id", "error", "error_code"})
CACHED_TRIGGER_KEYS = frozenset(
    {"message", "extension_id", "status", "already_scanned", "scan_type"}
)
STARTED_TRIGGER_KEYS = CACHED_TRIGGER_KEYS | {"attempt_id", "deep_scan_limit"}

# Numbers under a score name that public responses still carry. Paths use "."
# between keys, with the extension id of a batch response left out. Do not add
# to this list.
KNOWN_NUMERIC_SCORES = frozenset(
    {
        "total_risk_score",
        "governance_bundle.signal_pack.chromestats.total_risk_score",
        "summary.governance_bundle.signal_pack.chromestats.total_risk_score",
    }
)

# One transparent pixel.
PNG = base64.b64encode(
    bytes.fromhex(
        "89504e470d0a1a0a0000000d49484452000000010000000108060000001f15c489"
        "0000000d49444154789c6300010000050001a5f645400000000049454e44ae426082"
    )
).decode()


@pytest.fixture
def api(monkeypatch, tmp_path):
    """The API with at most one stored report; scans and credit use are recorded."""
    if main.limiter is not None:
        main.limiter.reset()
    launched, spent = AsyncMock(return_value=None), MagicMock(return_value=None)
    state = {"row": None}

    def install(row):
        state["row"] = row
        return row

    def stored(extension_id):
        row = state["row"]
        if row is None or extension_id != row["extension_id"]:
            return None
        return deepcopy(row)

    with (
        patch.object(main, "db") as db,
        patch.dict(main.scan_results, {}, clear=True),
        patch.dict(main.scan_status, {}, clear=True),
        patch.dict(main._last_deep_scan_at, {}, clear=True),
        patch.dict(main._failed_refresh_at, {}, clear=True),
        patch.dict(main._running_store_scans, {}, clear=True),
        patch.dict(main.scan_user_ids, {}, clear=True),
        patch.object(main, "run_analysis_workflow", launched),
        patch.object(main, "_consume_deep_scan", spent),
        patch.object(main, "_get_current_user_id", return_value=None),
        patch.object(main, "RESULTS_DIR", tmp_path),
    ):
        db.scan_attempts = Database(str(tmp_path / "scan.db")).scan_attempts
        db.get_scan_result.side_effect = stored
        db.get_recent_scans.side_effect = lambda *a, **k: (
            [deepcopy(state["row"])] if state["row"] else []
        )
        yield TestClient(main.app, raise_server_exceptions=False), install, launched
    if main.limiter is not None:
        main.limiter.reset()


def _numeric_scores(value, path=()):
    """Every path in a JSON value whose key names a score and holds a number."""
    found = set()
    if isinstance(value, dict):
        for key, item in value.items():
            here = path + (key,)
            if (
                re.search("score", key, re.IGNORECASE)
                and isinstance(item, (int, float))
                and not isinstance(item, bool)
            ):
                found.add(".".join(here))
            found |= _numeric_scores(item, here)
    elif isinstance(value, list):
        for item in value:
            found |= _numeric_scores(item, path)
    return found


# --- how the published versions read a report ---------------------------------


def _label_1_0_1(p):
    """extractRiskLevel() of extension 1.0.1, without its retired score branches."""
    for retired in (
        (p.get("risk_and_signals") or {}).get("risk"),
        (p.get("scoring_v2") or {}).get("overall_score"),
        p.get("overall_security_score"),
    ):
        assert retired is None, "1.0.1 would label the report from a score"
    level = (
        (p.get("scoring_v2") or {}).get("risk_level")
        or p.get("overall_risk")
        or p.get("risk_level")
    )
    if not level:
        return "UNKNOWN"
    level = str(level).upper()
    return {"CRITICAL": "HIGH", "NONE": "LOW", "MED": "MEDIUM", "MODERATE": "MEDIUM"}.get(
        level, level
    )


def _findings(p):
    """extractFindings() of 1.0.1 and 1.1.0, and the finding count of 1.2.0."""
    count = (p.get("risk_and_signals") or {}).get("total_findings")
    return count if count is not None else p.get("total_findings")


def _name(p):
    metadata = p.get("metadata") or {}
    return (
        p.get("extension_name")
        or metadata.get("title")
        or metadata.get("name")
        or (p.get("manifest") or {}).get("name")
    )


@pytest.mark.parametrize("kind", sorted(STATES))
def test_a_report_keeps_what_every_published_version_reads(api, kind):
    client, install, _ = api
    install(_row(STATES[kind]))
    response = client.get(f"/api/scan/results/{EXTENSION_ID}", headers=SOFT)
    assert response.status_code == 200
    report = response.json()

    assert set(report) == REPORT_KEYS
    assert report.get("_st") is None
    assert report["status"] == "completed"
    assert isinstance(_name(report), str) and _name(report)
    assert isinstance(report["manifest"]["version"], str)
    assert report["slug"] is None or isinstance(report["slug"], str)

    # 1.0.1 and 1.1.0: the label and the finding count.
    assert _label_1_0_1(report) == LABELS[kind]
    assert report["overall_risk"] == report["risk_level"]
    assert isinstance(_findings(report), int) and _findings(report) >= 0

    # 1.2.0: the verdict, its reasons and the three assessments.
    assert report["final_verdict"] in VERDICTS
    assert isinstance(report["final_authority"], str)
    assert all(isinstance(reason, str) for reason in report["final_reasons"])
    assessments = {a["dimension"]: a for a in report["assessments"]}
    assert set(assessments) == {"security", "privacy", "governance"}
    for entry in assessments.values():
        assert entry["level"] in ("none", "note", "concern", "violation")
        assert entry["coverage"] in ("complete", "partial", "none")


def test_a_missing_report_is_a_soft_not_found_on_request(api):
    client, _, _ = api
    soft = client.get(f"/api/scan/results/{UNKNOWN_ID}", headers=SOFT)
    assert soft.status_code == 200
    assert soft.json()["_st"] == "not_found"
    assert client.get(f"/api/scan/results/{UNKNOWN_ID}").status_code == 404


def test_batch_results_map_each_id_to_a_report_or_not_found(api):
    client, install, _ = api
    install(_row(REVIEW_STATE))
    response = client.post(
        "/api/scan/batch-results", json={"extension_ids": [EXTENSION_ID, UNKNOWN_ID]}
    )
    assert response.status_code == 200
    body = response.json()
    assert set(body) == {EXTENSION_ID, UNKNOWN_ID}
    assert body[UNKNOWN_ID]["_st"] == "not_found"
    report = body[EXTENSION_ID]
    assert set(report) <= REPORT_KEYS
    assert report["final_verdict"] in VERDICTS
    assert _label_1_0_1(report) == LABELS["review"]
    assert isinstance(_findings(report), int)
    assert len(report["assessments"]) == 3


def test_recent_lists_rows_under_recent(api):
    client, install, _ = api
    install(_row(REVIEW_STATE))
    response = client.get("/api/recent?limit=6&search=Bundle")
    assert response.status_code == 200
    body = response.json()
    assert isinstance(body["recent"], list) and body["recent"]
    (row,) = body["recent"]
    assert row["extension_id"] == EXTENSION_ID
    assert isinstance(row["extension_name"], str)


def test_status_says_whether_a_scan_completed(api):
    client, _, _ = api
    main.scan_status[EXTENSION_ID] = "completed"
    body = client.get(f"/api/scan/status/{EXTENSION_ID}").json()
    assert set(body) == STATUS_KEYS
    assert body["scanned"] is True and body["status"] == "completed"
    assert client.get(f"/api/scan/status/{UNKNOWN_ID}").json()["scanned"] is False


def test_trigger_on_a_stored_report_answers_already_scanned(api):
    client, install, launched = api
    install(_row(REVIEW_STATE))
    response = client.post("/api/scan/trigger", json={"url": STORE_URL})
    assert response.status_code == 200
    body = response.json()
    assert set(body) == CACHED_TRIGGER_KEYS
    assert body["status"] == "completed" and body["already_scanned"] is True
    launched.assert_not_called()


def test_trigger_on_a_new_extension_starts_a_scan(api):
    client, _, launched = api
    url = f"https://chromewebstore.google.com/detail/x/{UNKNOWN_ID}"
    response = client.post("/api/scan/trigger", json={"url": url})
    assert response.status_code == 200
    body = response.json()
    assert set(body) == STARTED_TRIGGER_KEYS
    assert body["status"] == "running" and body["already_scanned"] is False
    assert body["scan_type"] == "deep_scan"


def test_icon_serves_the_stored_image(api):
    client, install, _ = api
    row = _row(REVIEW_STATE)
    row.update(icon_base64=PNG, icon_media_type="image/png")
    main.scan_results[EXTENSION_ID] = install(row)
    response = client.get(f"/api/scan/icon/{EXTENSION_ID}")
    assert response.status_code == 200
    assert response.headers["content-type"].startswith("image/png")
    assert response.content == base64.b64decode(PNG)
    # The popups fall back to their own placeholder on an error; an unknown id
    # must still answer, never fail.
    unknown = client.get(f"/api/scan/icon/{UNKNOWN_ID}")
    assert unknown.status_code in (200, 404)
    if unknown.status_code == 200:
        assert unknown.headers["content-type"].startswith("image/")


# --- no number under a score name ------------------------------------------------


def _public_responses(client):
    yield client.get(f"/api/scan/results/{EXTENSION_ID}").json()
    for report in (
        client.post("/api/scan/batch-results", json={"extension_ids": [EXTENSION_ID]})
        .json()
        .values()
    ):
        yield report
    for row in client.get("/api/recent?limit=6").json()["recent"]:
        yield row


@pytest.mark.parametrize("kind", sorted(STATES))
def test_no_public_response_gains_a_numeric_score(api, kind):
    client, install, _ = api
    install(_row(STATES[kind]))
    served = set()
    for body in _public_responses(client):
        served |= _numeric_scores(body)
    assert served <= KNOWN_NUMERIC_SCORES, sorted(served - KNOWN_NUMERIC_SCORES)


def test_the_score_check_finds_a_score_anywhere():
    assert _numeric_scores({"a": [{"risk_score": 3}], "score": "x", "scored": True}) == {
        "a.risk_score"
    }
