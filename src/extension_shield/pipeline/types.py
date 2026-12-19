"""Typed values the scan pipeline passes between its parts."""

from dataclasses import dataclass, field
from enum import Enum
from typing import Any, Dict, List, Optional, Tuple


class PipelineMode(str, Enum):
    """Which coordinator runs a scan (the ``SCAN_PIPELINE`` setting)."""

    # The LangGraph graph, workflow/graph.py. The default.
    LANGGRAPH = "langgraph"
    # The typed coordinator, pipeline/coordinator.py.
    TYPED = "typed"
    # LangGraph serves; the typed coordinator is checked against it (pipeline/compare.py).
    COMPARE = "compare"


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


@dataclass(frozen=True)
class Difference:
    """One place where two runs disagree. ``where`` is a dotted path; list items are numbered."""

    where: str
    old: Any
    new: Any


@dataclass
class Comparison:
    """What compare mode found for one scan. Logged; never stored or served."""

    scan_id: str
    old_steps: List[str]
    new_steps: List[str]
    # Steps the typed run ran again, and steps it was given the old run's answer for.
    rerun: List[str] = field(default_factory=list)
    replayed: List[str] = field(default_factory=list)
    differences: List[Difference] = field(default_factory=list)
    error: Optional[str] = None

    @property
    def same(self) -> bool:
        """True when the runs took the same steps, agreed everywhere and the typed run finished."""
        return self.error is None and self.old_steps == self.new_steps and not self.differences
