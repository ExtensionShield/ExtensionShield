"""The `scoring_v2` block a scan stores, now that no score is computed.

The weighted-score engine was removed in phase 7.6. A scan still stores a
`scoring_v2` block, because stored reports and their replay read it: the served
decision copies, the verdict-implied risk level, the coverage reasons and the gate
results with the ids of the triggered ones. It carries no score, weight, factor or confidence. The API serves only
its verdict copies (`decision`, `reasons`, `decision_authority`).
"""

from __future__ import annotations

from typing import Any, Dict, Iterable, List, Optional, Sequence

from extension_shield.scoring.coverage import INSUFFICIENT_DATA_REASON, Coverage
from extension_shield.utils.verdict_risk import verdict_risk_level

# The version stamps of the last engine release. A stored report with these
# stamps carries the evidence the decision table replays, so it reads as
# current; new scans keep the stamps for the same reason. They name no engine.
SCORING_VERSION = "2.4.20"
WEIGHTS_VERSION = "v2"


def gate_result_records(gates: Optional[Iterable[Any]]) -> List[Dict[str, Any]]:
    """Every evaluated gate, as stored with the scan."""
    return [
        {
            "gate_id": gate.gate_id,
            "decision": gate.decision,
            "triggered": gate.triggered,
            "confidence": gate.confidence,
            "reasons": gate.reasons,
        }
        for gate in gates or ()
    ]


def scoring_block(
    *,
    verdict: str,
    reasons: Sequence[str],
    authority: Optional[str],
    coverage: Coverage,
    gate_results: Optional[Iterable[Any]] = None,
) -> Dict[str, Any]:
    """The stored `scoring_v2` block of a scan decided by the decision table."""
    gates = list(gate_results or ())
    return {
        "scoring_version": SCORING_VERSION,
        "weights_version": WEIGHTS_VERSION,
        "decision": verdict,
        "reasons": list(reasons),
        "decision_authority": authority,
        "risk_level": verdict_risk_level(verdict),
        "coverage_review_reasons": list(coverage.gaps),
        "insufficient_data": coverage.insufficient_data,
        "insufficient_data_reason": (
            INSUFFICIENT_DATA_REASON if coverage.insufficient_data else None
        ),
        # Blocking gates first, then warnings, as the stored reports list them.
        "hard_gates_triggered": [
            gate.gate_id
            for decision in ("BLOCK", "WARN")
            for gate in gates
            if gate.triggered and gate.decision == decision
        ],
        "gate_results": gate_result_records(gates),
    }
