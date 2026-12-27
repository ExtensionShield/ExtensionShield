"""Typed values the scan pipeline passes between its parts."""

from dataclasses import dataclass, field
from typing import Any, Dict, List, Tuple


@dataclass(frozen=True)
class StepCall:
    """One step a coordinator ran: its name, the step it named next, and the keys it changed."""

    name: str
    goto: str
    changed: Tuple[str, ...]


@dataclass
class ScanRun:
    """A scan as the typed coordinator ran it: the final state and the steps, in order."""

    state: Dict[str, Any]
    steps: List[StepCall] = field(default_factory=list)
