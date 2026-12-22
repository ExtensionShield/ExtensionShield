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


@dataclass(frozen=True)
class Failure:
    """An exception that ended a run: its type's name and the step it came from, never its message."""

    type: str
    step: str


@dataclass
class Comparison:
    """What compare mode found for one scan. Logged as one line without values; never stored or served."""

    old_steps: List[str] = field(default_factory=list)
    new_steps: List[str] = field(default_factory=list)
    # Steps the typed run ran again, and steps it was given the old run's answer for.
    rerun: List[str] = field(default_factory=list)
    replayed: List[str] = field(default_factory=list)
    differences: List[Difference] = field(default_factory=list)
    # Why the typed run failed or could not be checked; and the graph's own failure,
    # which is raised to the caller as before.
    error: Optional[Failure] = None
    served_error: Optional[Failure] = None
    # How each path ended: decided, no_decision, failed, or for the typed path not_run.
    served_outcome: str = "failed"
    typed_outcome: str = "not_run"
    # The record each path sealed, held for the caller and never logged or stored.
    served_record: Optional[Dict[str, Any]] = None
    typed_record: Optional[Dict[str, Any]] = None
    # Milliseconds, which add up to the scan's wall time: the graph's run and the
    # typed run, each without the comparison's own work, and that work: the
    # recorder's copies and every check.
    served_ms: Optional[int] = None
    typed_ms: Optional[int] = None
    compare_ms: Optional[int] = None
    # Log records the typed run's steps emitted, by level; kept out of the logs.
    typed_logs: Dict[str, int] = field(default_factory=dict)
    # The step the typed run is in or last ran.
    typed_step: Optional[str] = None
    # A failure of the comparison's own work, never of either path: its type's name,
    # and in place of a step the stage it came from (compare.OWN_STAGES). The scan
    # is served all the same; only the graph's own exception is ever raised.
    compare_error: Optional[Failure] = None

    @property
    def same(self) -> bool:
        """True when the runs took the same steps, agreed everywhere and both checks finished."""
        return (
            self.error is None
            and self.served_error is None
            and self.compare_error is None
            and self.old_steps == self.new_steps
            and not self.differences
        )
