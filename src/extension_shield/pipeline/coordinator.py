"""The typed scan coordinator: the workflow's steps, run by plain Python.

It runs the same step functions the LangGraph graph runs (pipeline/steps.py),
starting at the same step, and follows the step each one names next until one
names ``END``. Its cleanup step names the typed coordinator in the evidence
record. It keeps the scan's state the way that graph keeps it:

* a key that is not a field of ``WorkflowState`` is dropped, from the input
  and from every step's update;
* each step gets its own copy of the state's top level, so a key a step
  assigns without returning it is not kept. A change made inside a value is
  kept, as there;
* the result holds the keys that were given or written, and no others; a
  value of None counts as written;
* an exception from a step ends the scan and is raised to the caller.

``run`` runs every step in the caller's thread, as the graph's ``invoke``
does. ``arun`` runs each step in the event loop's default thread pool with a
copy of the caller's context, as the graph's ``ainvoke`` does.

Two things the graph tolerates are refused here, because no step does them: a
step named next that does not exist (the graph logs a warning and stops), and
a step that would run a second time (the graph stops after 10,007 steps).
"""

import asyncio
from typing import Any, Dict, List, Mapping, Optional, Tuple, get_type_hints

from extension_shield.pipeline.steps import ENTRY, TYPED_STEPS, StepFunction
from extension_shield.pipeline.types import ScanRun, StepCall
from extension_shield.workflow.node_types import END, Step
from extension_shield.workflow.state import WorkflowState

STATE_KEYS = frozenset(get_type_hints(WorkflowState))


class StepError(RuntimeError):
    """A step named a step that does not exist or already ran, or returned something else."""


def start_state(initial: Mapping[str, Any]) -> Dict[str, Any]:
    """The state a scan starts with: the input's ``WorkflowState`` fields, as given."""
    return {key: value for key, value in initial.items() if key in STATE_KEYS}


def apply(state: Dict[str, Any], result: Step) -> Tuple[str, ...]:
    """Write a step's update into ``state``; return the keys it wrote."""
    written = []
    for key, value in (result.update or {}).items():
        if key in STATE_KEYS:
            state[key] = value
            written.append(key)
    return tuple(written)


class TypedPipeline:
    """The typed coordinator. ``invoke`` and ``ainvoke`` are called as the compiled graph's are."""

    def __init__(self, steps: Optional[Mapping[str, StepFunction]] = None, entry: str = ENTRY):
        self.steps: Mapping[str, StepFunction] = TYPED_STEPS if steps is None else steps
        self.entry = entry

    def _next(self, name: str, ran: List[StepCall]) -> StepFunction:
        if name not in self.steps:
            raise StepError(f"no step is named {name!r}")
        if any(call.name == name for call in ran):
            raise StepError(f"step {name!r} would run a second time")
        return self.steps[name]

    @staticmethod
    def _checked(name: str, result: Any) -> Step:
        if not isinstance(result, Step):
            raise StepError(f"step {name!r} returned {type(result).__name__}, not a Step")
        return result

    def run(self, initial: Mapping[str, Any]) -> ScanRun:
        """Run the scan in this thread."""
        scan = ScanRun(state=start_state(initial))
        name = self.entry
        while name != END:
            step = self._next(name, scan.steps)
            result = self._checked(name, step(dict(scan.state)))
            scan.steps.append(StepCall(name, result.goto, apply(scan.state, result)))
            name = result.goto
        return scan

    async def arun(self, initial: Mapping[str, Any]) -> ScanRun:
        """Run the scan, each step in the event loop's default thread pool."""
        scan = ScanRun(state=start_state(initial))
        name = self.entry
        while name != END:
            step = self._next(name, scan.steps)
            result = self._checked(name, await asyncio.to_thread(step, dict(scan.state)))
            scan.steps.append(StepCall(name, result.goto, apply(scan.state, result)))
            name = result.goto
        return scan

    def invoke(self, initial: Mapping[str, Any]) -> Dict[str, Any]:
        """The final state, as the compiled graph's ``invoke`` returns it."""
        return self.run(initial).state

    async def ainvoke(self, initial: Mapping[str, Any]) -> Dict[str, Any]:
        """The final state, as the compiled graph's ``ainvoke`` returns it."""
        return (await self.arun(initial)).state
