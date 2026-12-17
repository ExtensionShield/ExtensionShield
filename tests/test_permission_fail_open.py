"""
A permission is never recorded as reasonable without a judgement (D4).

The permission analyzer once failed open: on any exception during model analysis
it set is_reasonable=True ("reasonable to avoid blocking"), so a failed analysis
was scored and rendered as verified-safe. The value became tri-state:
True=reasonable, False=unreasonable, None=not assessed.

The analyzer asks no model, so a scan records every known
permission as not assessed, and the signal pack holds no opinion about a
permission whatever an analyzer result says. Older reports keep the values they
were saved with, and the report still shows not assessed as "Unknown".
"""

import pytest
from reportlab.platypus import Table

from extension_shield.core.analyzers.permissions import PermissionsAnalyzer
from extension_shield.core.report_generator import ReportGenerator
from extension_shield.governance.signal_pack import SignalPack
from extension_shield.governance.tool_adapters import PermissionsAdapter


# --- source: a permission is not assessed, NOT reasonable ---------------------

def test_a_known_permission_is_not_assessed_not_reasonable():
    analyzer = PermissionsAnalyzer()
    analyzer.permission_notes = {"cookies": {"does": "x", "grants": []}}

    _summary, details = analyzer._analyze_permissions(["cookies"])

    assert details["cookies"]["is_reasonable"] is None
    assert details["cookies"]["is_reasonable"] is not True  # the old false-safe
    assert details["cookies"]["status"] == "unavailable"


# --- adapter: no opinion about a permission is stored ---------------------------

def _permissions_for(perm_details):
    sp = SignalPack(scan_id="t")
    PermissionsAdapter().adapt(
        {"permissions_analysis": {"permissions_details": perm_details}},
        {"permissions": list(perm_details.keys())},
        sp,
    )
    return sp


@pytest.mark.parametrize("is_reasonable", [None, False, True])
def test_no_opinion_about_a_permission_reaches_the_signal_pack(is_reasonable):
    details = {"debugger": {"is_reasonable": is_reasonable, "justification_reasoning": "Because."}}
    sp = _permissions_for(details)

    assert sp.permissions.api_permissions == ["debugger"]
    assert sp.permissions.unreasonable_permissions == []
    assert sp.permissions.permission_analysis == []
    assert sp.evidence == []


def test_a_scan_whose_permission_analyzer_gave_no_result_is_not_decided():
    with pytest.raises(ValueError):
        PermissionsAdapter().adapt(
            {"permissions_analysis": None}, {"permissions": ["tabs"]}, SignalPack(scan_id="t")
        )


# --- report: unavailable renders as "Unknown", never verified-safe -----------

def _perm_rows(permissions_analysis):
    elements = ReportGenerator()._create_permissions_section(permissions_analysis)
    rows = []
    for el in elements:
        if isinstance(el, Table):
            rows.extend(getattr(el, "_cellvalues", []) or [])
    return rows


def test_report_renders_unknown_for_unavailable_permission():
    rows = _perm_rows(
        {"permissions_details": {"cookies": {"is_reasonable": None}}}
    )
    cookie_row = [r for r in rows if r and r[0] == "cookies"][0]
    # Must NOT read as verified-safe ("Yes" / "Low").
    assert cookie_row[1] == "Unknown"
    assert cookie_row[1] != "Yes"
    assert cookie_row[2] != "Low"


def test_report_still_renders_yes_low_for_reasonable():
    rows = _perm_rows(
        {"permissions_details": {"storage": {"is_reasonable": True}}}
    )
    row = [r for r in rows if r and r[0] == "storage"][0]
    assert row[1] == "Yes"
    assert row[2] == "Low"
