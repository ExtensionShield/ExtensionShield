"""Model provider errors never reach a served report.

The permission analyzer once stored the provider's raw error after "Analysis
unavailable: ", which can carry account or billing details. New scans store a
fixed text; served copies of older reports are scrubbed the same way.
"""

import copy

from extension_shield.api import retired_score_fields
from extension_shield.api.served_errors import REPLACEMENT, scrub
from extension_shield.core.analyzers.permissions import UNAVAILABLE_TEXT, PermissionsAnalyzer

PROVIDER_ERROR = (
    "Analysis unavailable: Error code: 429 - {'error': {'message': 'account billing detail'}}"
)


def _stored_report():
    details = {
        "tabs": {"status": "unavailable", "is_reasonable": None, "justification_reasoning": PROVIDER_ERROR},
        "storage": {"status": "ok", "is_reasonable": True, "justification_reasoning": "Saves settings."},
    }
    return {
        "extension_id": "a" * 32,
        "permissions_analysis": {"permissions_details": details},
        "governance_bundle": {
            "signal_pack": {"permissions": {"permission_analysis": [{"justification": PROVIDER_ERROR}]}},
            "evidence_index": {"ev_1": {"snippet": f"tabs: {PROVIDER_ERROR}"}},
        },
        "summary": {"report_view_model": {"evidence": {"permissions_summary": {"permissions_details": details}}}},
    }


def test_failed_model_call_stores_fixed_text(monkeypatch):
    analyzer = PermissionsAnalyzer()
    analyzer.permission_notes = {"cookies": {"does": "x", "grants": []}}

    def provider_error(*_args, **_kwargs):
        raise RuntimeError("Error code: 429 - account billing detail")

    monkeypatch.setattr(analyzer, "_analyze_permission", provider_error)
    _summary, details = analyzer._analyze_permissions("Ext", "desc", ["cookies"])

    assert details["cookies"]["justification_reasoning"] == UNAVAILABLE_TEXT
    assert details["cookies"]["status"] == "unavailable"


def test_served_report_has_no_provider_error():
    served = retired_score_fields.strip_report(_stored_report())
    text = repr(served)

    assert "Error code" not in text
    assert "billing" not in text
    assert served["permissions_analysis"]["permissions_details"]["tabs"]["justification_reasoning"] == REPLACEMENT
    assert served["governance_bundle"]["evidence_index"]["ev_1"]["snippet"] == f"tabs: {REPLACEMENT}"


def test_scrub_keeps_other_text_and_the_stored_report():
    stored = _stored_report()
    before = copy.deepcopy(stored)

    served = retired_score_fields.strip_report(stored)

    assert stored == before
    assert served["permissions_analysis"]["permissions_details"]["storage"]["justification_reasoning"] == "Saves settings."


def test_scrub_returns_clean_values_unchanged():
    clean = {"a": ["x", {"b": "Analysis unavailable."}], "n": 3}
    assert scrub(clean) is clean


def test_enforcement_bundle_is_scrubbed():
    stored = _stored_report()
    served = retired_score_fields.strip_enforcement({"bundle": stored["governance_bundle"]})
    assert "Error code" not in repr(served)


def test_list_rows_are_scrubbed():
    served = retired_score_fields.strip_rows({"recent": [_stored_report()]}, key="recent")
    assert "Error code" not in repr(served)
