"""Verify the VirusTotal inputs behind already-scored reports."""

from dataclasses import dataclass

from pydantic import ValidationError

from extension_shield.governance.signal_pack import SignalPack
from extension_shield.scoring.engine import ScoringEngine
from extension_shield.scoring.weights import SecurityFactors
from extension_shield.utils.virustotal_stats import COMPLETED_OUTCOMES, completed_detection_stats

PROVIDER_REVIEW_REASON = (
    "Stored VirusTotal coverage could not be verified from completed file checks; "
    "the historical score requires manual review."
)

_COUNT_FIELDS = ("total_engines", "malicious_count", "suspicious_count")
_ENGINE_OUTCOMES = {
    "timeout",
    "confirmed-timeout",
    "failure",
    "type-unsupported",
    *COMPLETED_OUTCOMES,
}
_REQUIRED_SCORE_FIELDS = (
    "overall_score",
    "security_score",
    "privacy_score",
    "governance_score",
    "overall_confidence",
    "decision",
    "gate_results",
)
_SCORE_FIELDS = (
    *_REQUIRED_SCORE_FIELDS,
    "hard_gates_triggered",
    "coverage_review_reasons",
    "coverage_cap_applied",
    "coverage_cap_reason",
    "insufficient_data",
    "insufficient_data_reason",
)


def _dict(value: object) -> dict:
    return value if isinstance(value, dict) else {}


def _valid_count(value: object) -> bool:
    return type(value) is int and value >= 0


@dataclass(frozen=True)
class FileCoverage:
    total_engines: int
    malicious_count: int
    suspicious_count: int

    @classmethod
    def from_counts(cls, record: dict) -> "FileCoverage | None":
        counts = [record.get(key) for key in _COUNT_FIELDS]
        if all(_valid_count(count) for count in counts):
            return cls(*counts)
        return None


@dataclass(frozen=True)
class CompletedFileResults:
    counts: FileCoverage
    completed_files: int
    files_with_detections: int


def _completed_files(raw: dict) -> CompletedFileResults | None:
    files = raw.get("file_results")
    if raw.get("enabled") is not True or not isinstance(files, list):
        return None

    total = malicious = suspicious = attempted = found = completed_files = detected_files = 0
    for file in files:
        if not isinstance(file, dict):
            return None
        result = file.get("virustotal")
        if result is None and (file.get("skipped") is True or file.get("error")):
            continue
        if not isinstance(result, dict) or type(result.get("found")) is not bool:
            return None
        attempted += 1
        if not result["found"]:
            if result.get("detection_stats"):
                return None
            continue
        found += 1
        counts = result.get("detection_stats")
        if (
            not isinstance(counts, dict)
            or not _ENGINE_OUTCOMES.intersection(counts)
            or any(not _valid_count(counts[key]) for key in _ENGINE_OUTCOMES.intersection(counts))
        ):
            return None
        normalized = completed_detection_stats(counts)
        completed_files += int(normalized["total_engines"] > 0)
        detected_files += int(normalized["malicious"] > 0 or normalized["suspicious"] > 0)
        total = max(total, normalized["total_engines"])
        malicious += normalized["malicious"]
        suspicious += normalized["suspicious"]

    for key, expected in (
        ("files_analyzed", attempted),
        ("total_malicious", malicious),
        ("total_suspicious", suspicious),
        ("files_with_detections", detected_files),
    ):
        if key in raw and (not _valid_count(raw[key]) or raw[key] != expected):
            return None
    if "files_found_in_vt" in raw:
        reported = raw["files_found_in_vt"]
        # Older records counted found files with failed-only results as covered.
        if not _valid_count(reported) or not completed_files <= reported <= found:
            return None
    return CompletedFileResults(
        FileCoverage(total, malicious, suspicious), completed_files, detected_files
    )


def project_virustotal_analysis(raw: dict, completed_files: int) -> dict:
    """Expose verified completed coverage without modifying the saved analysis."""
    files = []
    for file in raw["file_results"]:
        result = file.get("virustotal")
        if result and result["found"]:
            stats = result["detection_stats"]
            counts = {**stats, **completed_detection_stats(stats)}
            file = {**file, "virustotal": {**result, "detection_stats": counts}}
        files.append(file)

    projected = {**raw, "files_found_in_vt": completed_files, "file_results": files}
    if completed_files == 0 and files:
        projected["summary"] = {
            **_dict(raw.get("summary")),
            "threat_level": "unknown",
            "recommendation": "No completed VirusTotal engine results are available for the sampled files.",
        }
    return projected


def _vt_factor(scoring: dict) -> dict:
    factors = _dict(scoring.get("security_layer")).get("factors")
    if isinstance(factors, list):
        return next(
            (
                factor
                for factor in factors
                if isinstance(factor, dict) and factor.get("name") == SecurityFactors.VIRUSTOTAL
            ),
            {},
        )
    return {}


def _uses_virustotal(record: dict) -> bool:
    return any(record.get(key) not in (None, 0) for key in _COUNT_FIELDS)


def _score(pack: SignalPack, manifest: dict) -> dict:
    engine = ScoringEngine(weights_version="v1")
    result = engine.calculate_scores(
        pack, manifest, user_count=pack.webstore_stats.installs, as_of=pack.created_at
    )
    scoring = result.model_dump_for_api()
    explanation = engine.get_explanation()
    scoring.update(
        weights_version="v1",
        created_at=pack.created_at.isoformat(),
        explanation=explanation.to_dict() if explanation else None,
        gate_results=[
            {
                "gate_id": gate.gate_id,
                "decision": gate.decision,
                "triggered": gate.triggered,
                "confidence": gate.confidence,
                "reasons": gate.reasons,
            }
            for gate in engine.get_gate_results()
        ],
    )
    return scoring


@dataclass(frozen=True)
class ProviderReplay:
    reason: str | None = None
    rebuilt_bundle: dict | None = None
    completed_files: int | None = None


def verify_provider_replay(
    sources: tuple[dict, ...],
    bundles: list[dict],
    flat_scoring: tuple[dict, ...],
    *,
    rebuild: bool,
) -> ProviderReplay:
    """Check coverage claims even when the stored decision has a current stamp."""
    packs = [_dict(bundle.get("signal_pack")) for bundle in bundles]
    provider_packs = [_dict(pack.get("virustotal")) for pack in packs]
    nested_scoring = [_dict(bundle.get("scoring_v2")) for bundle in bundles]
    scoring_copies = [*nested_scoring, *flat_scoring]
    factors = [_vt_factor(scoring) for scoring in scoring_copies]
    claimed = any(_uses_virustotal(pack) for pack in provider_packs) or any(
        (factor.get("confidence") not in (None, 0))
        or _uses_virustotal(_dict(factor.get("details")))
        for factor in factors
    )
    raw_records = [
        source["virustotal_analysis"] for source in sources if source.get("virustotal_analysis")
    ]
    if not claimed and all(
        isinstance(raw, dict)
        and raw.get("enabled") is False
        and not any(
            raw.get(key)
            for key in (
                "file_results",
                "files_found_in_vt",
                "files_with_detections",
                "total_malicious",
                "total_suspicious",
            )
        )
        for raw in raw_records
    ):
        return ProviderReplay()

    ambiguous = ProviderReplay(reason=PROVIDER_REVIEW_REASON)
    outcomes = [_completed_files(_dict(raw)) for raw in raw_records]
    if not outcomes or outcomes[0] is None or any(item != outcomes[0] for item in outcomes):
        return ambiguous
    completed = outcomes[0].counts
    completed_files = outcomes[0].completed_files
    saved = [FileCoverage.from_counts(pack) for pack in provider_packs]
    if not claimed and completed == FileCoverage(0, 0, 0):
        return ProviderReplay(completed_files=completed_files)
    if (
        not saved
        or any(item is None for item in saved)
        or any(pack.get("enabled") is not True for pack in provider_packs)
    ):
        return ambiguous
    if any(
        FileCoverage.from_counts(_dict(factor.get("details"))) != saved[0]
        for factor in factors
        if factor
    ):
        return ambiguous
    if all(item == completed for item in saved):
        return ProviderReplay(completed_files=completed_files)

    # A denominator correction leaves the detection counts used by rules intact.
    # Rebuild only from a single coherent, complete set of original scoring inputs.
    manifests = [source["manifest"] for source in sources if source.get("manifest")]
    if (
        not rebuild
        or len(bundles) != 1
        or not manifests
        or any(manifest != manifests[0] for manifest in manifests)
        or not isinstance(manifests[0], dict)
        or type(manifests[0].get("manifest_version")) is not int
        or (saved[0].malicious_count, saved[0].suspicious_count)
        != (completed.malicious_count, completed.suspicious_count)
    ):
        return ambiguous

    try:
        pack = SignalPack.model_validate(packs[0], strict=False)
        if (
            pack.created_at.utcoffset() is None
            or pack.model_dump(mode="json") != packs[0]
            or not all(key in nested_scoring[0] for key in _REQUIRED_SCORE_FIELDS)
        ):
            return ambiguous
        original = _score(pack, manifests[0])
        if any(
            scoring[key] != original.get(key)
            for scoring in scoring_copies
            for key in _SCORE_FIELDS
            if key in scoring
        ):
            return ambiguous
        pack.virustotal.total_engines = completed.total_engines
        pack.virustotal.ratios = (
            {
                "malicious_ratio": completed.malicious_count / completed.total_engines,
                "suspicious_ratio": completed.suspicious_count / completed.total_engines,
            }
            if completed.total_engines
            else {}
        )
        corrected = _score(pack, manifests[0])
    except (ValidationError, AttributeError, KeyError, TypeError, ValueError, OverflowError):
        return ambiguous

    return ProviderReplay(
        completed_files=completed_files,
        rebuilt_bundle={
            **bundles[0],
            "signal_pack": pack.model_dump(mode="json"),
            "scoring_v2": corrected,
        },
    )
