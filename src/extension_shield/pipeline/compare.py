"""Compare mode: LangGraph serves the scan, and the typed coordinator is checked against it.

The LangGraph graph runs the scan as it always has, and its final state is what
the scan returns. Each step it runs is recorded: a copy of the state it was
given and of the Step it returned. The typed coordinator then runs the same
scan from the same initial state, on the same unpacked files, in lockstep:

* every step is first checked to have been given the same state the graph gave
  it, apart from the fields in ``VOLATILE``;
* a step that reaches outside the scan's own state is not run again. It reads
  the store, downloads or unpacks a package, asks chrome-stats.com or a model,
  or deletes a file (``REPLAYED``, and the decision step when it would read the
  store page itself). The typed run is given the graph's answer instead, so
  compare mode makes no second request and writes or deletes nothing;
* every other step (routing, the manifest, privacy and the decision) runs
  again, and its Step is checked against the graph's.

The two final states are then compared. One line is logged for each scan
(``[PIPELINE_COMPARE]``) with the steps, the places that differ and any error
of the typed run. It holds no field values. Nothing is stored, and nothing the
scan returns changes: a failure of the typed run is logged and the graph's
result is served. The analyzers are not run a second time here; that is what
the offline comparisons do (docs/scoring/2026-12-typed-pipeline-compare.md).
"""

import copy
import json
import logging
from typing import Any, Callable, Dict, Iterable, List, Mapping, Optional, Tuple

from extension_shield.pipeline.coordinator import TypedPipeline
from extension_shield.pipeline.steps import STEPS, StepFunction
from extension_shield.pipeline.types import Comparison, Difference
from extension_shield.workflow import node_types as step
from extension_shield.workflow.node_types import Step

logger = logging.getLogger(__name__)

# Fields that differ between two runs of the same scan: clocks and durations,
# and what is worked out from them. ``*`` stands for any one key or list item.
# Every other field must be equal.
VOLATILE: Tuple[str, ...] = (
    "start_time",
    "end_time",
    "analyzer_runs.*.duration_ms",
    "analyzer_runs.*.late",
    "evidence_record.scan.as_of",
    # Covers ``scan.as_of``; the content hash, which leaves it out, is compared.
    "evidence_record.hashes.record",
    "evidence_record.runs.*.duration_ms",
    "evidence_record.runs.*.late",
    "governance_bundle.facts.created_at",
    "governance_bundle.signal_pack.created_at",
    "governance_bundle.signal_pack.evidence.*.timestamp",
    "governance_bundle.evidence_index.evidence.*.created_at",
    "governance_bundle.report.created_at",
    "governance_bundle.report.rule_results.*.triggered_at",
    "governance_bundle.rule_results.rule_results.*.triggered_at",
    "governance_bundle.store_listing.extraction.extracted_at",
    "governance_report.created_at",
    "governance_report.rule_results.*.triggered_at",
)

# Steps that reach outside the scan's own state, whatever the scan: the typed
# run is given the graph's answer. The decision step is added when it would
# read the store page itself (``replays``).
REPLAYED = frozenset(
    {
        step.EXTENSION_METADATA_NODE,  # the store page and chrome-stats.com
        step.CHROMESTATS_DOWNLOADER_NODE,  # a download from chrome-stats.com
        step.EXTENSION_DOWNLOADER_NODE,  # a store download, or unpacking a package
        step.EXTENSION_ANALYZER_NODE,  # chrome-stats.com, from one of the analyzers
        step.NARRATION_NODE,  # a model
        step.CLEANUP_NODE,  # deletes the downloaded package
    }
)
STORE_PAGE = "https://chromewebstore"
MAX_LOGGED = 20


def replays(name: str, state: Mapping[str, Any]) -> bool:
    """Whether compare mode gives the typed run the graph's answer for this step."""
    if name in REPLAYED:
        return True
    if name == step.GOVERNANCE_NODE:
        # The decision step reads the store page when a store scan has no listing yet
        # (workflow/governance_nodes.py, stage 5).
        path = state.get("chrome_extension_path") or ""
        return path.startswith(STORE_PAGE) and not state.get("extension_metadata")
    return False


# --- comparing two values -------------------------------------------------------


def _volatile(where: List[str], patterns: Iterable[str]) -> bool:
    for pattern in patterns:
        parts = pattern.split(".")
        if len(parts) == len(where) and all(p in ("*", w) for p, w in zip(parts, where)):
            return True
    return False


def differences(
    old: Any, new: Any, volatile: Iterable[str] = VOLATILE, where: str = ""
) -> List[Difference]:
    """Every place ``old`` and ``new`` differ, outside the ``volatile`` fields.

    Dictionaries are compared key by key and lists item by item, in order.
    Anything else is compared with ``==`` and must be of the same type. The
    ``volatile`` patterns are matched against paths from ``old`` and ``new``;
    ``where`` is put in front of each reported path.
    """
    patterns = tuple(volatile)
    out: List[Difference] = []

    def report(path: List[str], a: Any, b: Any) -> None:
        out.append(Difference(".".join([where, *path] if where else path), a, b))

    def walk(a: Any, b: Any, path: List[str]) -> None:
        if path and _volatile(path, patterns):
            return
        if isinstance(a, dict) and isinstance(b, dict):
            for key in sorted(set(a) | set(b), key=str):
                if key not in a or key not in b:
                    if not _volatile(path + [str(key)], patterns):
                        report(path + [str(key)], a.get(key), b.get(key))
                    continue
                walk(a[key], b[key], path + [str(key)])
        elif isinstance(a, (list, tuple)) and isinstance(b, (list, tuple)):
            if len(a) != len(b):
                report(path + ["length"], len(a), len(b))
            for index, (x, y) in enumerate(zip(a, b)):
                walk(x, y, path + [str(index)])
        elif type(a) is not type(b) or a != b:
            report(path, a, b)

    walk(old, new, [])
    return out


# --- the run --------------------------------------------------------------------


class _Recorder:
    """The graph's steps, each recording a copy of the state it is given and its Step."""

    def __init__(self) -> None:
        self.calls: Dict[str, Tuple[Dict[str, Any], Step]] = {}
        self.order: List[str] = []
        self.broken: Optional[str] = None

    def wrap(self, name: str, run: StepFunction) -> StepFunction:
        """``run``, recording a copy of the state it is given and of the Step it returns."""

        def recorded(state: Dict[str, Any]) -> Step:
            given = self._copy(state)
            result = run(state)
            kept = self._copy(result)
            self.order.append(name)
            if given is not None and kept is not None:
                self.calls[name] = (given, kept)
            return result

        recorded.__name__ = run.__name__
        recorded.__qualname__ = run.__qualname__
        recorded.__doc__ = run.__doc__
        return recorded

    def _copy(self, value: Any) -> Any:
        try:
            return copy.deepcopy(value)
        except Exception as exc:  # pylint: disable=broad-except
            self.broken = self.broken or f"a step's state could not be copied: {type(exc).__name__}"
            return None

    def steps(self, steps: Mapping[str, StepFunction]) -> Dict[str, StepFunction]:
        """Every step in ``steps``, recording."""
        return {name: self.wrap(name, run) for name, run in steps.items()}


def _lockstep(
    recorder: _Recorder, comparison: Comparison, steps: Mapping[str, StepFunction]
) -> Dict[str, StepFunction]:
    """The typed run's steps: each checks its input, then answers from the graph or runs again."""

    def make(name: str, run: StepFunction) -> Callable[[Dict[str, Any]], Step]:
        def checked(state: Dict[str, Any]) -> Step:
            if name not in recorder.calls:
                raise RuntimeError(f"the graph did not run {name}")
            given, answer = recorder.calls[name]
            comparison.differences.extend(differences(given, state, where=f"{name}.input"))
            if replays(name, given):
                comparison.replayed.append(name)
                return copy.deepcopy(answer)
            comparison.rerun.append(name)
            result = run(state)
            comparison.differences.extend(
                differences(answer.goto, result.goto, where=f"{name}.goto")
            )
            comparison.differences.extend(
                differences(answer.update or {}, result.update or {}, where=f"{name}.update")
            )
            return result

        checked.__name__ = run.__name__
        return checked

    return {name: make(name, run) for name, run in steps.items()}


def summary(comparison: Comparison) -> Dict[str, Any]:
    """The logged line: steps, counts and the places that differ, without their values."""
    return {
        "scan_id": comparison.scan_id,
        "same": comparison.same,
        "old_steps": comparison.old_steps,
        "new_steps": comparison.new_steps,
        "rerun": comparison.rerun,
        "replayed": comparison.replayed,
        "differences": len(comparison.differences),
        "where": [d.where for d in comparison.differences[:MAX_LOGGED]],
        "error": comparison.error,
    }


class ComparePipeline:
    """Compare mode. ``invoke`` and ``ainvoke`` are called as the graph's and return its state."""

    def __init__(self, steps: Optional[Mapping[str, StepFunction]] = None):
        self.steps: Mapping[str, StepFunction] = STEPS if steps is None else steps
        self.last: Optional[Comparison] = None

    def _graph(self, recorder: _Recorder):
        from extension_shield.workflow.graph import (  # pylint: disable=import-outside-toplevel
            build_graph,
        )

        return build_graph(steps=recorder.steps(self.steps))

    def _start(self, recorder: _Recorder, initial: Mapping[str, Any]) -> Comparison:
        comparison = Comparison(
            scan_id=str(initial.get("workflow_id") or ""),
            old_steps=list(recorder.order),
            new_steps=[],
        )
        if recorder.broken:
            comparison.error = f"RuntimeError: {recorder.broken}"
        return comparison

    def _finish(self, comparison: Comparison, served: Dict[str, Any], typed: Any) -> None:
        comparison.new_steps = [call.name for call in typed.steps]
        comparison.differences.extend(differences(served, typed.state, where="final"))

    def _log(self, comparison: Comparison) -> None:
        self.last = comparison
        logger.info("[PIPELINE_COMPARE] %s", json.dumps(summary(comparison), sort_keys=True))

    def invoke(self, initial: Mapping[str, Any]) -> Dict[str, Any]:
        """As ``ainvoke``, with every step in this thread."""
        recorder = _Recorder()
        served = self._graph(recorder).invoke(initial)
        comparison = self._start(recorder, initial)
        if comparison.error is None:
            try:
                typed = TypedPipeline(steps=_lockstep(recorder, comparison, self.steps)).run(
                    initial
                )
                self._finish(comparison, served, typed)
            except Exception as exc:  # pylint: disable=broad-except
                comparison.error = f"{type(exc).__name__}: {exc}"[:300]
        self._log(comparison)
        return served

    async def ainvoke(self, initial: Mapping[str, Any]) -> Dict[str, Any]:
        """Scan through the graph, check the typed coordinator, return the graph's state."""
        recorder = _Recorder()
        served = await self._graph(recorder).ainvoke(initial)
        comparison = self._start(recorder, initial)
        if comparison.error is None:
            try:
                typed = await TypedPipeline(steps=_lockstep(recorder, comparison, self.steps)).arun(
                    initial
                )
                self._finish(comparison, served, typed)
            except Exception as exc:  # pylint: disable=broad-except
                comparison.error = f"{type(exc).__name__}: {exc}"[:300]
        self._log(comparison)
        return served
