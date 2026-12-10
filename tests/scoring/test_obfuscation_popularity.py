"""Obfuscation: install count does not discount obfuscated code."""

import pytest

from extension_shield.governance.signal_pack import EntropySignalPack
from extension_shield.scoring.engine import ScoringEngine
from extension_shield.scoring.normalizers import normalize_entropy
from tests.scoring.utils import add_webstore_stats, make_min_signal_pack, make_test_manifest


def _entropy(obfuscated=3):
    return EntropySignalPack(
        files_analyzed=10,
        obfuscated_count=obfuscated,
        suspected_obfuscation_files=[f"f{i}.js" for i in range(obfuscated)],
    )


@pytest.mark.parametrize("installs", [None, 50, 100_000, 5_000_000])
def test_confidence_does_not_depend_on_installs(installs):
    factor = normalize_entropy(_entropy(), user_count=installs)
    assert factor.confidence == 0.9
    assert factor.severity == normalize_entropy(_entropy()).severity
    assert factor.details["user_count_adjusted"] is False


def test_no_files_analyzed_still_lowers_confidence():
    assert normalize_entropy(EntropySignalPack(files_analyzed=0)).confidence == 0.5


def test_popular_and_small_extensions_get_the_same_security_score_for_the_same_code():
    def security(installs):
        pack = make_min_signal_pack(scan_id=f"obf-{installs}")
        pack.entropy = _entropy(obfuscated=4)
        add_webstore_stats(pack, installs=installs, rating_avg=4.5)
        return ScoringEngine().calculate_scores(
            pack, make_test_manifest(), user_count=installs
        ).security_score

    assert security(2_000_000) == security(20_000)
