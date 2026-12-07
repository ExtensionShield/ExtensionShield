"""CaptureSignals: only real capture permissions or detected screenshot code count."""

import pytest

from extension_shield.governance.signal_pack import PermissionsSignalPack
from extension_shield.scoring.normalizers import normalize_capture_signals

MANIFEST = {"name": "Tab notes", "description": "Keep notes for the page you are on"}


def _capture(api_permissions, *, broad=False, manifest=MANIFEST, analysis=None):
    perms = PermissionsSignalPack(api_permissions=api_permissions, has_broad_host_access=broad)
    return normalize_capture_signals(perms, manifest, analysis)


def test_active_tab_is_not_a_capture_signal():
    factor = _capture(["storage", "activeTab"])
    assert factor.severity == 0.0
    assert factor.flags == []
    assert factor.details["capture_signals"] == []


def test_active_tab_with_broad_hosts_is_not_capture_with_network():
    factor = _capture(["activeTab", "scripting"], broad=True)
    assert factor.severity == 0.0
    assert "capture_with_network" not in factor.details["capture_signals"]


@pytest.mark.parametrize("permission", ["tabCapture", "desktopCapture"])
def test_capture_permissions_still_count(permission):
    factor = _capture([permission])
    assert factor.severity == pytest.approx(0.3)
    assert factor.details["capture_signals"] == [permission, "covert_capture_capability"]


def test_active_tab_adds_nothing_to_a_real_capture_permission():
    assert _capture(["tabCapture", "activeTab"]).severity == _capture(["tabCapture"]).severity


def test_detected_screenshot_code_still_counts_with_active_tab():
    analysis = {"screenshot_capture_analysis": {"detected": True}}
    factor = _capture(["activeTab"], analysis=analysis)
    assert factor.severity == pytest.approx(0.45)
    assert "screenshot_capture_detected" in factor.details["capture_signals"]


def test_disclosed_screenshot_tool_is_still_discounted():
    manifest = {"name": "Screenshot helper", "description": "Capture the page"}
    factor = _capture(["tabCapture"], manifest=manifest)
    assert factor.severity == pytest.approx(0.06)
