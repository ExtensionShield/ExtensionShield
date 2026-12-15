"""The offline scoring corpus: its schema, loading and validation.

Each corpus entry stores the inputs a scan decides from (a ``signal_pack`` plus
optional ``manifest`` / ``user_count`` / ``permissions_analysis``), never a
decided result, with an advisory human ``label`` and ``expected_verdict``.
The weight-preset comparison that used it (``compare_scoring_corpus``) was
removed with the weighted score in phase 7.6; the corpus stays for the
decision table's policy comparisons (ADR 0003, ADR 0006).

Fully offline. Import-safe; must not import from ``tests/``.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from extension_shield.governance.signal_pack import SignalPack

REQUIRED_FIELDS: Tuple[str, ...] = ("id", "name", "label", "inputs")
VALID_LABELS = {"benign", "malicious", "needs_review", "low_confidence", "unknown"}
VALID_VERDICTS = {"ALLOW", "NEEDS_REVIEW", "BLOCK"}


class CorpusError(ValueError):
    """Raised when a corpus file or entry is malformed."""


def load_corpus(path: Any) -> List[Dict[str, Any]]:
    """Load and validate a corpus JSON file.

    Accepts either a top-level JSON array of entries or an object with an
    ``entries`` array. Raises ``CorpusError`` on any structural problem.
    """
    p = Path(path)
    with p.open("r", encoding="utf-8") as f:
        data = json.load(f)
    if isinstance(data, dict):
        data = data.get("entries", data)
    if not isinstance(data, list):
        raise CorpusError(
            f"Corpus at {p} must be a JSON array or an object with an 'entries' array."
        )
    validate_corpus(data)
    return data


def validate_entry(entry: Any, index: Optional[int] = None) -> None:
    """Validate a single corpus entry, including that its signal_pack parses."""
    where = f"entry[{index}]" if index is not None else "entry"
    if not isinstance(entry, dict):
        raise CorpusError(f"{where} must be a JSON object.")
    for field in REQUIRED_FIELDS:
        if field not in entry:
            raise CorpusError(f"{where} is missing required field '{field}'.")
    if not isinstance(entry["id"], str) or not entry["id"]:
        raise CorpusError(f"{where} 'id' must be a non-empty string.")
    if not isinstance(entry["name"], str):
        raise CorpusError(f"{where} 'name' must be a string.")
    label = entry["label"]
    if label not in VALID_LABELS:
        raise CorpusError(
            f"{where} has invalid label {label!r}; expected one of {sorted(VALID_LABELS)}."
        )
    expected = entry.get("expected_verdict")
    if expected is not None and expected not in VALID_VERDICTS:
        raise CorpusError(
            f"{where} has invalid expected_verdict {expected!r}; "
            f"expected one of {sorted(VALID_VERDICTS)} or null."
        )
    inputs = entry["inputs"]
    if not isinstance(inputs, dict) or "signal_pack" not in inputs:
        raise CorpusError(f"{where} 'inputs' must be an object containing 'signal_pack'.")
    # Confirm the signal_pack input actually deserializes into a SignalPack.
    build_inputs(entry)


def validate_corpus(corpus: Any) -> None:
    """Validate an entire corpus: each entry, plus id uniqueness."""
    if not isinstance(corpus, list):
        raise CorpusError("Corpus must be a list of entries.")
    seen_ids: set = set()
    for i, entry in enumerate(corpus):
        validate_entry(entry, i)
        entry_id = entry["id"]
        if entry_id in seen_ids:
            raise CorpusError(f"Duplicate entry id {entry_id!r}.")
        seen_ids.add(entry_id)


def build_inputs(
    entry: Dict[str, Any],
) -> Tuple[SignalPack, Optional[Dict[str, Any]], Optional[int], Optional[Dict[str, Any]]]:
    """Deserialize a corpus entry's ``inputs``: the signal pack and its context."""
    inputs = entry["inputs"]
    try:
        pack = SignalPack.model_validate(inputs["signal_pack"])
    except Exception as exc:  # pydantic ValidationError or malformed dict
        raise CorpusError(
            f"entry {entry.get('id')!r} signal_pack failed SignalPack validation: {exc}"
        ) from exc
    manifest = inputs.get("manifest")
    user_count = inputs.get("user_count")
    permissions_analysis = inputs.get("permissions_analysis")
    return pack, manifest, user_count, permissions_analysis
