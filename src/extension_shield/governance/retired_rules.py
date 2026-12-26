"""Leave the findings of removed code rules out of a saved scan before it is replayed.

ADR 0008, §2.12. A new scan has no such finding, so a replay of an older one
must also lose what the finding led to: its severity count and the signals that
only it set.
"""

import logging

from pydantic import ValidationError

from extension_shield.governance.retired_evidence import is_retired_code_rule
from extension_shield.governance.schemas import Facts
from extension_shield.governance.signal_extractor import SignalExtractor
from extension_shield.governance.signal_pack import SignalPack

logger = logging.getLogger(__name__)


def _signal_types(pack: SignalPack, facts) -> set:
    """The signal types a scan with this evidence sets, by either extractor."""
    extractor = SignalExtractor()
    found = extractor.extract_from_signal_pack(pack).signals
    try:
        found = [*found, *extractor.extract(Facts.model_validate(facts)).signals]
    except ValidationError:
        logger.warning("Saved facts could not be read; signals come from the signal pack alone")
    return {str(signal.type) for signal in found}


def without_retired_code_findings(bundle: dict) -> dict:
    """The bundle without findings of removed code rules, or the bundle itself."""
    pack = bundle.get("signal_pack")
    sast = pack.get("sast") if isinstance(pack, dict) else None
    findings = sast.get("deduped_findings") if isinstance(sast, dict) else None
    if not isinstance(findings, list):
        return bundle
    retired = [f for f in findings if isinstance(f, dict) and is_retired_code_rule(f.get("check_id"))]
    if not retired:
        return bundle

    try:
        read = SignalPack.model_validate(pack)
    except ValidationError:
        return bundle  # Damaged: the saved signals stay, and they can only add a review.

    counts = dict(read.sast.counts_by_severity)
    per_file = dict(read.sast.raw_findings)
    for finding in read.sast.deduped_findings:
        if not is_retired_code_rule(finding.check_id):
            continue
        matches = len(finding.spans or [None])
        if finding.severity in counts:
            counts[finding.severity] = max(0, counts[finding.severity] - matches)
        if finding.file_path in per_file:
            per_file[finding.file_path] = max(0, per_file[finding.file_path] - matches)
    per_file = {path: count for path, count in per_file.items() if count}
    kept_sast = {
        **sast,
        "deduped_findings": [f for f in findings if f not in retired],
        "counts_by_severity": counts,
        "raw_findings": per_file,
        "files_with_findings": len(per_file),
    }
    kept_pack = {**pack, "sast": kept_sast}

    facts = bundle.get("facts")
    security = facts.get("security_findings") if isinstance(facts, dict) else None
    kept_facts = facts
    if isinstance(security, dict) and isinstance(security.get("sast_findings"), list):
        kept_facts = {**facts, "security_findings": {**security, "sast_findings": [
            f for f in security["sast_findings"]
            if not (isinstance(f, dict) and is_retired_code_rule(f.get("finding_type")))
        ]}}
    out = {**bundle, "signal_pack": kept_pack}
    if isinstance(facts, dict):
        out["facts"] = kept_facts

    saved = bundle.get("signals")
    listed = saved.get("signals") if isinstance(saved, dict) else saved
    if isinstance(listed, list):
        gone = _signal_types(read, facts) - _signal_types(
            SignalPack.model_validate(kept_pack), kept_facts
        )
        kept = [s for s in listed if not (isinstance(s, dict) and s.get("type") in gone)]
        out["signals"] = {**saved, "signals": kept} if isinstance(saved, dict) else kept
    return out
