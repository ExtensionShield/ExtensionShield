"""
ExtensionShield decision package.

The decision table (ADR 0006) decides every verdict from findings and coverage:
`decision_table` grades the findings, `decision.resolve()` turns the three
assessments into a verdict, `gates` and `coverage` read the signal pack, and
`shadow` records the practice models. The weighted score, its weights and its
normalizers were removed in phase 7.6.
"""

from extension_shield.scoring.models import Decision, RiskLevel

from extension_shield.scoring.gates import (
    GateResult,
    GateConfig,
    HardGates,
    get_hard_gate_summary,
)

__all__ = [
    "RiskLevel",
    "Decision",
    "GateResult",
    "GateConfig",
    "HardGates",
    "get_hard_gate_summary",
]
