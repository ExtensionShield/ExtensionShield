"""Manifest factor: an absent CSP key is only a finding where the browser has no default."""

import pytest

from extension_shield.governance.signal_pack import PermissionsSignalPack
from extension_shield.scoring.normalizers import normalize_manifest_posture


def _manifest_factor(manifest):
    return normalize_manifest_posture(manifest, PermissionsSignalPack())


def test_mv3_without_csp_key_is_not_a_finding():
    factor = _manifest_factor({"manifest_version": 3})
    assert factor.severity == 0.0
    assert "missing_csp" not in factor.flags
    assert factor.details["csp_source"] == "mv3_default"
    assert factor.details["has_csp"] is False


def test_mv3_with_its_own_csp_scores_the_same_as_the_default():
    declared = _manifest_factor(
        {
            "manifest_version": 3,
            "content_security_policy": {"extension_pages": "script-src 'self'; object-src 'self'"},
        }
    )
    assert declared.severity == _manifest_factor({"manifest_version": 3}).severity
    assert declared.details["csp_source"] == "manifest"


def test_mv2_without_csp_key_is_still_penalised():
    factor = _manifest_factor({"manifest_version": 2})
    assert factor.severity == pytest.approx(0.5)
    assert {"missing_csp", "mv2_legacy"} <= set(factor.flags)
    assert factor.details["csp_source"] == "missing"


@pytest.mark.parametrize("version", [None, "3", True, 3.0])
def test_unreadable_manifest_version_is_treated_as_mv2(version):
    manifest = {} if version is None else {"manifest_version": version}
    factor = _manifest_factor(manifest)
    assert "missing_csp" in factor.flags
    assert "mv2_legacy" in factor.flags
