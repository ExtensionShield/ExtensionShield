"""Validation of what a worker returns (ADR 0007 §12.2).

A worker writes one JSON object on its result channel: its run record, in the
form ``core/analyzer_runs.record`` gives it (ADR 0006 §3), and, optionally, its
observations under ``observations``. The coordinator checks the size first,
then parses strictly (UTF-8, no duplicate keys, no NaN or Infinity), then checks
the record field by field against the analyzer it launched. Anything else is an
``error`` run with class ``invalid_output``.

Free text cannot travel in a record: ``reason`` and an error's ``exception``
must be short identifiers, so a worker cannot put package content into what is
stored and reported with the scan. Observations are not checked here beyond
being an object; their schema belongs to each analyzer (I9b).

Not used by any scan yet.
"""

from __future__ import annotations

import importlib
import json
import re
from typing import TYPE_CHECKING

if TYPE_CHECKING:  # pragma: no cover
    from extension_shield.core.analyzer_runs import Analyzer


def _runs():
    """core/analyzer_runs, imported when first needed: it imports the analyzers."""
    return importlib.import_module("extension_shield.core.analyzer_runs")


DEFAULT_CAP_BYTES = 8 * 1024 * 1024
RECORD_KEYS = (
    "analyzer_id",
    "result_key",
    "method",
    "outcome",
    "reason",
    "error",
    "scope",
    "duration_ms",
    "soft_deadline_ms",
    "late",
)
OPTIONAL_KEYS = ("observations",)
SCOPE_KEYS = ("unit", "expected", "analyzed", "unaccounted")
IDENTIFIER = re.compile(r"[a-z][a-z0-9_]{0,63}")
EXCEPTION_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_.]{0,127}")


class RecordInvalid(ValueError):
    """A worker's output is not a valid record. ``reason`` is an identifier."""

    def __init__(self, reason: str, detail: str = ""):
        super().__init__(f"{reason}: {detail}" if detail else reason)
        self.reason = reason


def _unique_keys(pairs):
    seen = {}
    for key, value in pairs:
        if key in seen:
            raise RecordInvalid("record_duplicate_key")
        seen[key] = value
    return seen


def _no_constants(name):
    raise RecordInvalid("record_not_json", f"{name} is not allowed")


def parse(raw: bytes, cap_bytes: int = DEFAULT_CAP_BYTES) -> dict:
    """The JSON object in ``raw``, parsed strictly; RecordInvalid otherwise."""
    if not isinstance(raw, (bytes, bytearray)):
        raise RecordInvalid("record_not_bytes")
    if len(raw) > cap_bytes:
        raise RecordInvalid("record_too_large", f"{len(raw)} bytes, cap {cap_bytes}")
    if not raw.strip():
        raise RecordInvalid("record_empty")
    try:
        text = bytes(raw).decode("utf-8")
        document = json.loads(text, object_pairs_hook=_unique_keys, parse_constant=_no_constants)
    except RecordInvalid:
        raise
    except (UnicodeDecodeError, ValueError, RecursionError) as error:
        raise RecordInvalid("record_not_json", type(error).__name__) from None
    if not isinstance(document, dict):
        raise RecordInvalid("record_not_object")
    return document


def _count(value, name):
    if value is None:
        return
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise RecordInvalid("record_schema", f"{name} must be a count or null")


def check(document: dict, analyzer: Analyzer) -> dict:
    """The run record in ``document``, checked against ``analyzer``; RecordInvalid otherwise."""
    keys = set(document)
    missing = [key for key in RECORD_KEYS if key not in keys]
    unknown = sorted(keys - set(RECORD_KEYS) - set(OPTIONAL_KEYS))
    if missing or unknown:
        raise RecordInvalid("record_schema", f"missing {missing}, unknown {len(unknown)}")
    for key, wanted in (
        ("analyzer_id", analyzer.analyzer_id),
        ("result_key", analyzer.key),
        ("method", analyzer.method),
    ):
        if document[key] != wanted:
            raise RecordInvalid("record_wrong_analyzer", key)
    outcome = document["outcome"]
    if outcome not in _runs().OUTCOMES:
        raise RecordInvalid("record_schema", "outcome")
    reason = document["reason"]
    if reason is not None and not (isinstance(reason, str) and IDENTIFIER.fullmatch(reason)):
        raise RecordInvalid("record_schema", "reason must be a short identifier or null")
    _check_error(document["error"], outcome)
    _check_scope(document["scope"], analyzer)
    _count(document["duration_ms"], "duration_ms")
    soft = int(round(_runs().SOFT_DEADLINE_SECONDS * 1000))
    if document["soft_deadline_ms"] != soft or isinstance(document["soft_deadline_ms"], bool):
        raise RecordInvalid("record_schema", "soft_deadline_ms")
    late = document["late"]
    if not isinstance(late, bool):
        raise RecordInvalid("record_schema", "late must be true or false")
    duration = document["duration_ms"]
    if late != (duration is not None and duration > soft):
        raise RecordInvalid("record_schema", "late does not match duration_ms")
    if "observations" in document and not isinstance(document["observations"], dict):
        raise RecordInvalid("record_schema", "observations must be an object")
    return {key: document[key] for key in RECORD_KEYS}


def _check_error(error, outcome):
    if outcome != "error":
        if error is not None:
            raise RecordInvalid("record_schema", "error is set for an outcome other than error")
        return
    if not isinstance(error, dict) or not {"class", "ended"} <= set(error) <= {
        "class",
        "ended",
        "exception",
    }:
        raise RecordInvalid("record_schema", "error")
    if error["class"] not in _runs().ERROR_CLASSES:
        raise RecordInvalid("record_schema", "error class")
    if error["ended"] is not None and error["ended"] not in _runs().ENDINGS:
        raise RecordInvalid("record_schema", "error ending")
    exception = error.get("exception")
    if exception is not None and not (
        isinstance(exception, str) and EXCEPTION_NAME.fullmatch(exception)
    ):
        raise RecordInvalid("record_schema", "exception must be a name")


def _check_scope(scope, analyzer):
    if not isinstance(scope, dict) or set(scope) != set(SCOPE_KEYS):
        raise RecordInvalid("record_schema", "scope")
    if scope["unit"] != analyzer.unit:
        raise RecordInvalid("record_wrong_analyzer", "scope unit")
    for key in SCOPE_KEYS[1:]:
        _count(scope[key], f"scope {key}")


def validate(raw: bytes, analyzer: Analyzer, cap_bytes: int = DEFAULT_CAP_BYTES):
    """(run record, observations or None) from a worker's output; RecordInvalid otherwise."""
    document = parse(raw, cap_bytes)
    run = check(document, analyzer)
    return run, document.get("observations")


def run_or_error(raw: bytes, analyzer: Analyzer, cap_bytes: int = DEFAULT_CAP_BYTES, seconds=None):
    """The worker's run record, or an ``error`` run when its output is invalid.

    The error run is ``invalid_output``; the worker returned (ending
    ``returned``) and its reason is why the output was refused.
    """
    try:
        run, observations = validate(raw, analyzer, cap_bytes)
    except RecordInvalid as invalid:
        return (
            _runs().record(
                analyzer,
                "error",
                reason=invalid.reason,
                error_class="invalid_output",
                ended="returned",
                seconds=seconds,
            ),
            None,
        )
    return run, observations
